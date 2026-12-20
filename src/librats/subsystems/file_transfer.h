#pragma once

// FileTransfer: sends a file or a whole directory to a peer.
//
//   auto* files = node.add_subsystem(std::make_unique<FileTransfer>("./incoming"));
//   files->on_offer([=](const FileTransfer::Offer& offer) {
//       static_cast<void>(files->accept(offer.from, offer.id, "./downloads/" + offer.name));
//   });
//   files->on_complete([](const PeerId&, std::uint64_t id, bool ok, const std::string& path) {});
//   auto id = files->send_file(peer, "movie.mkv");
//
// The sender offers, the receiver accepts (and says where to) or rejects, the sender streams. Every
// file ends with its SHA-256, and is moved into place only once what was written matches it. A
// transfer that was cut short can be continued: accept_resume().
//
// Callbacks: on_offer runs on a network thread. on_progress and on_complete run on the node's pool,
// for one transfer one at a time and in order; when on_complete comes, the transfer's files are
// closed and what it leaves behind is gone. Keep all of them short: those threads are shared. They
// may call anything here. Set them before the node starts.
//
// How it works: a transfer has no thread. What there is to do for it is done in short steps on the
// node's pool (node/runtime.h), never two at once; with nothing to do it only waits, and holds up
// nobody. Messages and the application's calls wake it. A sender stops when `window_bytes` are
// unconfirmed by the receiver or the link to it is full, whichever comes first.
//
// Safety: an offer is refused if a path in it could lead out of the destination or its sizes do not
// add up, and a transfer fails if its sender does not keep to what it offered, or sends on and on
// without waiting. Files are received under names of our own making, from the sender's PeerId and
// the transfer's id.
//
// Wire format (MessageType::FileChunk payload, big-endian):
//   OFFER    [1][id:u64][flags:u8][total:u64][name_len:u16][name][file_count:u32]
//                                      { [path_len:u16][path][size:u64] } x file_count
//   RESPONSE [2][id:u64][accept:u8]{[start_offset:u64]}   (offset: what a resuming receiver has)
//   CHUNK    [3][id:u64][file_index:u32][offset:u64][data]
//   FILE_END [4][id:u64][file_index:u32][sha256:32]
//   PROGRESS [5][id:u64][received:u64]      (of all files; moves the sender's window)
//   COMPLETE [6][id:u64][ok:u8]             (from the receiver)
//   CANCEL   [7][id:u64]
//   PAUSE    [8][id:u64]
//   RESUME   [9][id:u64]
// `id` is the sender's: it names a transfer only together with the peer.

#include "librats/core/bytes.h"
#include "librats/core/result.h"
#include "librats/node/peer_network.h"
#include "librats/node/tasks.h"
#include "librats/peer/peer_id.h"
#include "librats/util/rats_export.h"

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace librats {

class Runtime;

class RATS_API FileTransfer final : public Subsystem {
public:
    struct Config {
        std::uint32_t chunk_size = 64 * 1024;         // of a file in one message
        std::uint32_t window_bytes = 4 * 1024 * 1024; // sent and not confirmed, at most
        std::uint32_t progress_interval = 256 * 1024; // confirm at least every so many bytes
        std::uint32_t transfer_timeout_secs = 60;     // give up one that stands still; 0: never
        // An offer waits for a person or an application, not for the network. On both sides: the
        // sender takes back one nobody answered, the receiver rejects one its application ignored.
        std::uint32_t offer_timeout_secs = 300; // 0: never
        bool verify_integrity = true;           // compare the SHA-256 of what was received
        std::string temp_directory = ".";       // for files on their way
    };

    enum class State : std::uint8_t {
        Pending,
        Active,
        Paused,
        Completed,
        Failed,
        Cancelled
    };
    enum class Direction : std::uint8_t {
        Sending,
        Receiving
    };

    struct FileEntry {
        std::string relative_path; // in the directory sent, separated by '/'
        std::uint64_t size = 0;
    };

    struct Offer {
        PeerId from;
        std::uint64_t id = 0;
        std::string name;       // of the file or directory: one path component, or empty
        std::uint64_t size = 0; // of all files
        bool is_directory = false;
        std::vector<FileEntry> files; // exactly one unless it is a directory
    };

    struct Progress {
        std::uint64_t id = 0;
        PeerId peer;
        Direction direction = Direction::Sending;
        State status = State::Pending;
        std::uint64_t bytes_transferred = 0;
        std::uint64_t total_bytes = 0;
        std::uint32_t files_completed = 0;
        std::uint32_t total_files = 0;

        double transfer_rate_bps = 0.0;       // bytes per second lately, smoothed
        double average_rate_bps = 0.0;        // bytes per second since the first byte
        std::chrono::milliseconds elapsed{0}; // since the first byte
        std::chrono::milliseconds estimated_time_remaining{0}; // at the recent rate; 0: unknown

        // Within [0, 100].
        [[nodiscard]] double percent() const {
            if (total_bytes == 0) {
                return status == State::Completed ? 100.0 : 0.0;
            }
            return static_cast<double>(bytes_transferred) / static_cast<double>(total_bytes) *
                   100.0;
        }
    };

    struct Stats {
        std::uint64_t bytes_sent = 0;
        std::uint64_t bytes_received = 0;
        std::uint64_t completed = 0;
        std::uint64_t failed = 0;
    };

    using OfferHandler = std::function<void(const Offer&)>;
    using ProgressHandler = std::function<void(const Progress&)>;
    // `path` is what was sent, or where it was received to; empty for a rejected offer. The id
    // alone does not name a transfer: every node's first is 1.
    using CompleteHandler = std::function<void(const PeerId& peer, std::uint64_t id, bool success,
                                               const std::string& path)>;

    explicit FileTransfer(std::string temp_directory = ".");
    explicit FileTransfer(Config config);
    ~FileTransfer() override;

    FileTransfer(const FileTransfer&) = delete;
    FileTransfer& operator=(const FileTransfer&) = delete;
    FileTransfer(FileTransfer&&) = delete;
    FileTransfer& operator=(FileTransfer&&) = delete;

    // Without one, every offer is rejected.
    void on_offer(OfferHandler handler) { offer_handler_ = std::move(handler); }
    void on_progress(ProgressHandler handler) { progress_handler_ = std::move(handler); }
    void on_complete(CompleteHandler handler) { complete_handler_ = std::move(handler); }

    // Everything below may be called from any thread.

    // Offers a file. The transfer's id, or Errc::not_found when `path` is not a file.
    [[nodiscard]] Result<std::uint64_t> send_file(const PeerId& to, const std::string& path);
    // Offers everything in a directory: lists it first, which takes a while for a large one.
    // Errc::not_found when `path` is not a directory; another error when a part of it cannot be
    // read. Links to files are sent as files, links to directories are left out.
    [[nodiscard]] Result<std::uint64_t> send_directory(const PeerId& to, const std::string& path);

    // Accepts an offer. `path` is the file to write, or the directory to fill.
    // Errc::not_found when there is no such offer, invalid_state when it was answered already.
    Status accept(const PeerId& from, std::uint64_t id, const std::string& path);

    // Accepts a file and continues from `partial_path`, the part of it an earlier attempt left.
    // This attempt goes on writing there, and leaves it for the next one if it fails too: only a
    // partial that became the file is gone, or one proved wrong.
    //
    // That it is the beginning of the same file is found out at the end, from the SHA-256. One as
    // long as the file or longer is started over. So is any if the sender does not know how to
    // continue: that costs the whole file again, but not the transfer.
    //
    // Errors as for accept(); also unsupported for a directory, and invalid_argument when
    // `partial_path` is empty or the destination itself.
    Status accept_resume(const PeerId& from, std::uint64_t id, const std::string& path,
                         const std::string& partial_path);

    // Errc::not_found when there is no such offer.
    Status reject(const PeerId& from, std::uint64_t id);

    // From either side. Errc::not_found when there is no such transfer (any more), invalid_state
    // when it cannot be paused (it does not run) or resumed (it is not paused).
    Status cancel(const PeerId& peer, std::uint64_t id);
    Status pause(const PeerId& peer, std::uint64_t id);
    Status resume(const PeerId& peer, std::uint64_t id);

    [[nodiscard]] Stats stats() const;

    // Whether a path from a peer stays inside the directory it is joined to: relative, without a
    // drive letter, and without "." or "..".
    [[nodiscard]] static bool is_safe_relative_path(const std::string& path);

    void attach(NodeContext& ctx) override;
    Status start() override;
    void stop() override;

private:
    struct Transfer;
    struct Outgoing;
    struct Incoming;
    struct Piece;
    using Key = std::tuple<PeerId, Direction, std::uint64_t>;
    using Transfers = std::map<Key, std::shared_ptr<Transfer>>;

    // On a network thread.
    void on_message(const PeerId& from, ByteView payload);
    void handle_offer(const Offer& offer);
    void handle_response(const PeerId& from, std::uint64_t id, bool accepted, std::uint64_t start);
    void handle_piece(const PeerId& from, std::uint64_t id, Piece piece);
    void handle_progress(const PeerId& from, std::uint64_t id, std::uint64_t received);
    void fail_all(const PeerId& peer);

    // Behind the calls above.
    std::uint64_t offer(const PeerId& to, const std::shared_ptr<Outgoing>& transfer);
    Status accept(const PeerId& from, std::uint64_t id, const std::string& path,
                  const std::string* partial_path);
    Status control(const PeerId& peer, std::uint64_t id, bool pause);

    // With mutex_ held.
    [[nodiscard]] Transfer* find(const PeerId& peer, Direction direction, std::uint64_t id) const;
    [[nodiscard]] Outgoing* find_outgoing(const PeerId& peer, std::uint64_t id) const;
    [[nodiscard]] Incoming* find_incoming(const PeerId& peer, std::uint64_t id) const;
    [[nodiscard]] Transfers::iterator first_with(const PeerId& peer);
    void add(const std::shared_ptr<Transfer>& transfer);
    void wake(Transfer& transfer);
    bool turn(Transfer& transfer, bool pause, bool by_peer);
    void finish(Transfer& transfer, State outcome, std::string why);

    void submit(std::shared_ptr<Transfer> transfer);

    degitx::async::Task<void> expire(); // on the loop

    // On the pool, for one transfer one at a time. Those that answer bool say whether there is more
    // to do at once.
    bool step(Transfer& transfer);
    void tell_pause(Transfer& transfer);
    bool send_some(Outgoing& t);
    [[nodiscard]] bool may_send(const Outgoing& transfer) const;
    Result<std::size_t> send_chunk(Outgoing& t, Bytes& buffer);
    bool receive_some(Incoming& t);
    bool prepare(Incoming& t);
    bool write(Incoming& t, const Piece& chunk);
    void confirm(Incoming& t, std::uint64_t received);
    bool end_file(Incoming& t, const Piece& end);
    static Status place(Incoming& t);
    bool complete_transfer(Incoming& t);
    Status hash_prefix(Transfer& transfer);
    bool end(Transfer& transfer, State outcome, std::string why = {});
    bool fail(Transfer& transfer, std::string why);
    void conclude(Transfer& transfer);
    void report_progress(Transfer& transfer);

    void send(const PeerId& peer, const Bytes& message);

    Config config_;
    OfferHandler offer_handler_;
    ProgressHandler progress_handler_;
    CompleteHandler complete_handler_;
    PeerNetwork* network_ = nullptr;
    Runtime* runtime_ = nullptr;

    // Guards what follows and the shared part of every transfer. Never held while a file is touched
    // or the application is called.
    mutable std::mutex mutex_;
    std::uint64_t next_id_ = 1;
    Transfers transfers_;
    std::vector<std::shared_ptr<Transfer>> waiting_; // to be worked on once there is a start()
    std::size_t submitted_ = 0;                      // transfers the pool has
    std::condition_variable idle_;                   // it has none
    bool expiring_ = false;                          // expire() runs
    Stats stats_;
    std::unique_ptr<Tasks> tasks_; // while running
};

} // namespace librats
