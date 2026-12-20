#include "librats/subsystems/file_transfer.h"

#include "librats/core/log.h"
#include "librats/crypto/digest.h"
#include "librats/node/node_context.h"
#include "librats/peer/peer.h"

#include <degitx/async/sleep.hpp>
#include <degitx/async/thread_pool.hpp>
#include <degitx/core/byte_io.hpp>
#include <degitx/crypto/sha256.hpp>
#include <degitx/sys/file.hpp>
#include <degitx/sys/paths.hpp>

#include <algorithm>
#include <deque>
#include <format>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

namespace librats {

namespace async = degitx::async;
using degitx::sys::File;
using degitx::sys::FileType;
using degitx::sys::OpenMode;

namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr std::uint8_t kOffer = 1;
constexpr std::uint8_t kResponse = 2;
constexpr std::uint8_t kChunk = 3;
constexpr std::uint8_t kFileEnd = 4;
constexpr std::uint8_t kProgress = 5;
constexpr std::uint8_t kComplete = 6;
constexpr std::uint8_t kCancel = 7;
constexpr std::uint8_t kPause = 8;
constexpr std::uint8_t kResume = 9;

// How much of a transfer is done before the others have their turn. A file counts for something
// even when it is empty.
constexpr std::size_t kStepBytes = std::size_t{256} * 1024;
constexpr std::size_t kFileCost = std::size_t{8} * 1024;

// What a receiver keeps for its disk before it takes the sender for one that ignores its window.
// Windows are not agreed on, so this is far above any sensible one.
constexpr std::uint64_t kMaxQueued = std::uint64_t{64} * 1024 * 1024;

constexpr auto kExpiryInterval = 1s;

// Every message starts with its op and the transfer's id; `body` is the room to reserve for what
// follows.
constexpr std::size_t kHeaderSize = 1 + 8;

Bytes message(std::uint8_t op, std::uint64_t id, std::size_t body = 0) {
    Bytes out(kHeaderSize);
    out[0] = op;
    degitx::write_be<std::uint64_t>(&out[1], id);
    out.reserve(kHeaderSize + body);
    return out;
}

Bytes response(std::uint64_t id, bool accepted) {
    Bytes out = message(kResponse, id, 1 + 8);
    out.push_back(accepted ? 1 : 0);
    return out;
}

Bytes complete(std::uint64_t id, bool ok) {
    Bytes out = message(kComplete, id, 1);
    out.push_back(ok ? 1 : 0);
    return out;
}

// A name in an OFFER: [len:u16][bytes].
void append_name(Bytes& out, const std::string& name) {
    degitx::append_be(out, static_cast<std::uint16_t>(name.size()));
    out.insert(out.end(), name.begin(), name.end());
}
std::optional<std::string_view> read_name(degitx::ByteReader& in) {
    const auto size = in.read_be<std::uint16_t>();
    return size ? in.read_string(*size) : std::nullopt;
}

// The smallest entry of an OFFER's list of files: an empty path and a size.
constexpr std::uint64_t kMinFileEntry = 2 + 8;

// An OFFER after its header; nullopt if it is malformed.
std::optional<FileTransfer::Offer> read_offer(degitx::ByteReader& in) {
    const auto is_directory = in.read_be<std::uint8_t>();
    const auto total = in.read_be<std::uint64_t>();
    const auto name = read_name(in);
    const auto count = in.read_be<std::uint32_t>();
    // The count is the peer's word: room is made only for what the message can hold.
    if (!is_directory || !total || !name || !count ||
        std::uint64_t{*count} * kMinFileEntry > in.remaining()) {
        return std::nullopt;
    }
    FileTransfer::Offer offer;
    // librats 3 on Windows gives "photos\cat.jpg" for "C:/photos\cat.jpg": it looked for a '\' only
    // where there was no '/'.
    offer.name = name->substr(name->rfind('\\') + 1);
    offer.size = *total;
    offer.is_directory = *is_directory != 0;
    offer.files.reserve((std::min<std::uint32_t>)(*count, 4096));
    for (std::uint32_t i = 0; i < *count; ++i) {
        const auto path = read_name(in);
        const auto size = in.read_be<std::uint64_t>();
        if (!path || !size) {
            return std::nullopt;
        }
        offer.files.push_back({.relative_path = std::string(*path), .size = *size});
    }
    return offer;
}

// What is wrong with an offer the application must not see; empty if nothing is.
std::string objection(const FileTransfer::Offer& offer) {
    // The name is the first thing an application appends to its download directory. An older sender
    // gives none for a path with a '/' at its end.
    if (!offer.name.empty() &&
        (!FileTransfer::is_safe_relative_path(offer.name) ||
         offer.name.find_first_of(std::string_view("/\\\0", 3)) != std::string::npos)) {
        return std::format("'{}' is not a file name", offer.name);
    }
    if (!offer.is_directory && offer.files.size() != 1) {
        return std::format("{} files, and no directory", offer.files.size());
    }
    std::uint64_t rest = offer.size;
    for (const FileTransfer::FileEntry& file : offer.files) {
        if (offer.is_directory && !FileTransfer::is_safe_relative_path(file.relative_path)) {
            return std::format("unsafe path '{}'", file.relative_path);
        }
        if (file.size > rest) {
            return "its files are larger than it says";
        }
        rest -= file.size;
    }
    return rest == 0 ? "" : "its files are smaller than it says";
}

Status make_parent(const std::string& path) {
    const std::string_view parent = degitx::sys::parent_path(path);
    return parent.empty() ? Status() : degitx::sys::create_directories(parent);
}

void remove_if_exists(const std::string& path) {
    if (const Status removed = degitx::sys::remove_file(path);
        !removed && removed != Errc::not_found) {
        DEGITX_LOG_WARN(kLogFileTransfer, "{}", removed.error().message());
    }
}

// Moves `from` to `to`, replacing what is there.
Status move_file(const std::string& from, const std::string& to) {
    if (degitx::sys::rename_file(from, to)) {
        return {};
    }
    // A rename does not cross volumes; whatever else was wrong, the copy says.
    DEGITX_TRY(degitx::sys::copy_file(from, to));
    remove_if_exists(from); // `to` is in place: a leftover does not undo that
    return {};
}

Error no_transfer(std::uint64_t id) {
    return Error{Errc::not_found, std::format("no transfer {} with that peer", id)};
}

// How fast it goes. The clock starts with the first byte; a long gap (a pause) is not slowness.
class Speed {
public:
    void sample(std::uint64_t bytes, Clock::time_point now) {
        if (start_ == Clock::time_point{}) {
            start_ = mark_ = now;
            mark_bytes_ = bytes;
            return;
        }
        const Clock::duration since = now - mark_;
        if (since < 250ms) {
            return;
        }
        if (since <= 2s) {
            const double latest = static_cast<double>(bytes - mark_bytes_) /
                                  std::chrono::duration<double>(since).count();
            recent_ = recent_ <= 0.0 ? latest : (0.4 * latest) + (0.6 * recent_);
        }
        mark_ = now;
        mark_bytes_ = bytes;
    }

    void describe(FileTransfer::Progress& progress, Clock::time_point now) const {
        const std::uint64_t bytes = progress.bytes_transferred;
        progress.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - start_);
        progress.transfer_rate_bps = recent_;
        if (progress.elapsed.count() > 0) {
            progress.average_rate_bps =
                static_cast<double>(bytes) * 1000.0 / static_cast<double>(progress.elapsed.count());
        }
        if (recent_ > 1.0 && progress.total_bytes > bytes) {
            progress.estimated_time_remaining = std::chrono::milliseconds(static_cast<std::int64_t>(
                static_cast<double>(progress.total_bytes - bytes) / recent_ * 1000.0));
        }
    }

private:
    Clock::time_point start_;
    Clock::time_point mark_;
    std::uint64_t mark_bytes_ = 0;
    double recent_ = 0.0; // bytes per second
};

} // namespace

// A transfer, in three parts by who may touch them.
struct FileTransfer::Transfer : std::enable_shared_from_this<Transfer> {
    explicit Transfer(Direction which) : direction(which) {}
    Transfer(const Transfer&) = delete;
    Transfer& operator=(const Transfer&) = delete;
    Transfer(Transfer&&) = delete;
    Transfer& operator=(Transfer&&) = delete;
    virtual ~Transfer() = default;

    // Does what there is to do; whether there is more at once.
    virtual bool advance(FileTransfer& owner) = 0;
    // Closes the file, and deletes it if it is of no use any more.
    virtual void discard() { file = File(); }

    // What it is: settled before its first step.
    Direction direction;
    PeerId peer;
    std::uint64_t id = 0;
    std::string name;
    std::string path; // what is sent, or where it goes
    bool is_directory = false;
    std::vector<FileEntry> files;
    std::uint64_t total_bytes = 0;

    [[nodiscard]] std::string path_of(std::size_t index) const {
        return is_directory ? degitx::sys::join_path(path, files[index].relative_path) : path;
    }

    // Guarded by mutex_.
    State status = State::Pending;
    std::uint64_t bytes_done = 0;
    std::uint32_t files_done = 0;
    Clock::time_point last_activity = Clock::now();
    bool finished = false; // and no longer in transfers_; its last step tells the application
    bool rejected = false;
    std::string why;          // it did not succeed
    bool working = false;     // the pool has it, or waiting_
    bool wanted = false;      // there may be something to do since the step began
    bool peer_paused = false; // what the peer takes it for: paused, or not

    // The step's.
    std::size_t current = 0;  // the file being sent or received
    File file;                // that file, once it is needed
    std::uint64_t offset = 0; // how much of it is sent or written
    std::uint64_t hashed = 0; // how much of that `hash` covers: less only when it is continued
    degitx::crypto::Sha256 hash;
    Speed speed;

    void next_file() {
        file = File();
        hash.reset();
        offset = hashed = 0;
        ++current;
    }
};

struct FileTransfer::Outgoing : Transfer {
    Outgoing() : Transfer(Direction::Sending) {}
    bool advance(FileTransfer& owner) override { return owner.send_some(*this); }

    std::uint64_t confirmed = 0; // guarded by mutex_
};

// A CHUNK, or a FILE_END if there is a digest.
struct FileTransfer::Piece {
    std::uint32_t file = 0;
    std::uint64_t offset = 0;
    Bytes data;
    std::optional<Sha256Digest> digest;

    [[nodiscard]] std::size_t cost() const noexcept { return data.size() + sizeof(Piece); }
};

struct FileTransfer::Incoming : Transfer {
    Incoming() : Transfer(Direction::Receiving) {}
    Incoming(const Incoming&) = delete;
    Incoming& operator=(const Incoming&) = delete;
    Incoming(Incoming&&) = delete;
    Incoming& operator=(Incoming&&) = delete;
    ~Incoming() override { Incoming::discard(); }
    bool advance(FileTransfer& owner) override { return owner.receive_some(*this); }

    std::string partial_path; // the application's, empty if it gave none

    // Guarded by mutex_.
    std::deque<Piece> queue;
    std::uint64_t queued = 0;

    // The step's.
    bool prepared = false;
    std::uint64_t confirmed = 0;
    std::uint64_t continued_at = 0; // what there was of the file already
    std::string temp_path;          // what `file` is written to
    bool keep_partial = true;

    // A partial of the application's is kept for the next attempt to continue.
    void discard() override {
        Transfer::discard(); // first: Windows does not delete an open file
        if (!temp_path.empty() && (partial_path.empty() || !keep_partial)) {
            remove_if_exists(temp_path);
        }
        temp_path.clear();
    }
};

bool FileTransfer::is_safe_relative_path(const std::string& path) {
    if (path.size() >= 2 && path[1] == ':') { // a Windows drive
        return false;
    }
    for (std::size_t start = 0;;) {
        const std::size_t end = path.find_first_of("/\\", start);
        const std::string_view part = std::string_view(path).substr(
            start, end == std::string::npos ? std::string::npos : end - start);
        if (part.empty() || part == "." || part == "..") {
            return false;
        }
        if (end == std::string::npos) {
            return true;
        }
        start = end + 1;
    }
}

FileTransfer::FileTransfer(std::string temp_directory)
    : FileTransfer(Config{.temp_directory = std::move(temp_directory)}) {}

FileTransfer::FileTransfer(Config config) : config_(std::move(config)) {
    config_.chunk_size = (std::max<std::uint32_t>)(config_.chunk_size, 1);
    config_.window_bytes = (std::max<std::uint32_t>)(config_.window_bytes, 1);
}

FileTransfer::~FileTransfer() {
    stop();
}

void FileTransfer::attach(NodeContext& ctx) {
    network_ = &ctx.network;
    runtime_ = &ctx.runtime;
    network_->on(MessageType::FileChunk,
                 [this](const Peer& peer, ByteView payload) { on_message(peer.id(), payload); });
    network_->on_peer_disconnected([this](const PeerId& id, CloseReason) { fail_all(id); });
    network_->on_peer_writable([this](const Peer& peer) {
        const std::lock_guard lock(mutex_);
        for (auto it = first_with(peer.id());
             it != transfers_.end() && std::get<PeerId>(it->first) == peer.id() &&
             it->second->direction == Direction::Sending;
             ++it) {
            wake(*it->second);
        }
    });
}

Status FileTransfer::start() {
    const std::lock_guard lock(mutex_);
    tasks_ = std::make_unique<Tasks>(runtime_->loop());
    for (std::shared_ptr<Transfer>& transfer : waiting_) {
        ++submitted_;
        submit(std::move(transfer));
    }
    waiting_.clear();
    expiring_ = !transfers_.empty();
    if (expiring_) {
        tasks_->spawn(expire());
    }
    return {};
}

void FileTransfer::stop() {
    std::unique_ptr<Tasks> tasks;
    {
        const std::lock_guard lock(mutex_);
        tasks = std::move(tasks_);
    }
    tasks.reset();

    // Destroyed after the lock is let go: they have files to delete.
    Transfers transfers;
    std::vector<std::shared_ptr<Transfer>> waiting;
    std::unique_lock lock(mutex_);
    idle_.wait(lock, [this] { return submitted_ == 0; }); // each makes the step it is at
    transfers.swap(transfers_);
    waiting.swap(waiting_);
}

FileTransfer::Stats FileTransfer::stats() const {
    const std::lock_guard lock(mutex_);
    return stats_;
}

void FileTransfer::send(const PeerId& peer, const Bytes& message) {
    // Nobody looks at the answer: what makes a transfer stop is peer_writable().
    static_cast<void>(network_->send(peer, MessageType::FileChunk, ByteView(message)));
}

// The transfers, with mutex_ held

FileTransfer::Transfer* FileTransfer::find(const PeerId& peer, Direction direction,
                                           std::uint64_t id) const {
    const auto it = transfers_.find(Key(peer, direction, id));
    return it == transfers_.end() ? nullptr : it->second.get();
}

FileTransfer::Outgoing* FileTransfer::find_outgoing(const PeerId& peer, std::uint64_t id) const {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-static-cast-downcast): the direction says it is one
    return static_cast<Outgoing*>(find(peer, Direction::Sending, id));
}

FileTransfer::Incoming* FileTransfer::find_incoming(const PeerId& peer, std::uint64_t id) const {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-static-cast-downcast): the direction says it is one
    return static_cast<Incoming*>(find(peer, Direction::Receiving, id));
}

FileTransfer::Transfers::iterator FileTransfer::first_with(const PeerId& peer) {
    return transfers_.lower_bound(Key(peer, Direction::Sending, std::uint64_t{0}));
}

void FileTransfer::add(const std::shared_ptr<Transfer>& transfer) {
    transfers_.emplace(Key(transfer->peer, transfer->direction, transfer->id), transfer);
    if (tasks_ && !expiring_) {
        expiring_ = true;
        tasks_->spawn(expire());
    }
}

void FileTransfer::wake(Transfer& transfer) {
    if (transfer.status == State::Pending) {
        return; // nothing to do before the answer
    }
    transfer.wanted = true;
    if (transfer.working) {
        return; // it looks again before it ends
    }
    transfer.working = true;
    if (tasks_) {
        ++submitted_;
        submit(transfer.shared_from_this());
    } else {
        waiting_.push_back(transfer.shared_from_this());
    }
}

// The transfer may be gone when this returns, unless the caller holds it.
void FileTransfer::finish(Transfer& transfer, State outcome, std::string why) {
    const Key key(transfer.peer, transfer.direction, transfer.id);
    transfer.finished = true;
    transfer.status = outcome;
    transfer.why = std::move(why);
    wake(transfer);
    transfers_.erase(key);
}

// The work

void FileTransfer::submit(std::shared_ptr<Transfer> transfer) {
    runtime_->pool().submit([this, transfer = std::move(transfer)]() mutable {
        if (step(*transfer)) {
            submit(std::move(transfer)); // behind the others, so that all have their turn
            return;
        }
        transfer.reset(); // before stop() may go on
        const std::lock_guard lock(mutex_);
        if (--submitted_ == 0) {
            idle_.notify_all();
        }
    });
}

bool FileTransfer::step(Transfer& transfer) {
    bool finished = false;
    {
        const std::lock_guard lock(mutex_);
        transfer.wanted = false;
        finished = transfer.finished;
    }
    if (finished) {
        conclude(transfer);
        return false;
    }
    const bool more = transfer.advance(*this);

    const std::lock_guard lock(mutex_);
    if (transfer.finished || (tasks_ && (more || transfer.wanted))) {
        return true;
    }
    transfer.working = false;
    return false;
}

// False if it is over already.
bool FileTransfer::end(Transfer& transfer, State outcome, std::string why) {
    const std::lock_guard lock(mutex_);
    if (transfer.finished) {
        return false;
    }
    finish(transfer, outcome, std::move(why));
    return true;
}

bool FileTransfer::fail(Transfer& transfer, std::string why) {
    if (end(transfer, State::Failed, std::move(why))) {
        send(transfer.peer, transfer.direction == Direction::Sending
                                ? message(kCancel, transfer.id)
                                : complete(transfer.id, false));
    }
    return false;
}

void FileTransfer::conclude(Transfer& transfer) {
    transfer.discard();
    if (transfer.rejected) {
        if (complete_handler_) {
            complete_handler_(transfer.peer, transfer.id, false, "");
        }
        return;
    }

    const std::string_view what = transfer.direction == Direction::Sending ? "Send" : "Receive";
    const bool success = transfer.status == State::Completed;
    {
        const std::lock_guard lock(mutex_);
        ++(success ? stats_.completed : stats_.failed);
    }
    if (success) {
        DEGITX_LOG_INFO(kLogFileTransfer, "{} [{}] completed: '{}'", what, transfer.id,
                        transfer.path);
    } else {
        DEGITX_LOG_WARN(kLogFileTransfer, "{} [{}] did not complete: {}", what, transfer.id,
                        transfer.why);
    }
    report_progress(transfer);
    if (complete_handler_) {
        complete_handler_(transfer.peer, transfer.id, success, transfer.path);
    }
}

void FileTransfer::report_progress(Transfer& transfer) {
    if (!progress_handler_) {
        return;
    }
    Progress progress;
    progress.id = transfer.id;
    progress.peer = transfer.peer;
    progress.direction = transfer.direction;
    progress.total_bytes = transfer.total_bytes;
    progress.total_files = static_cast<std::uint32_t>(transfer.files.size());
    {
        const std::lock_guard lock(mutex_);
        progress.status = transfer.status;
        progress.bytes_transferred = transfer.bytes_done;
        progress.files_completed = transfer.files_done;
    }
    const Clock::time_point now = Clock::now();
    transfer.speed.sample(progress.bytes_transferred, now);
    transfer.speed.describe(progress, now);
    progress_handler_(progress);
}

// Tells the peer of a pause or a resume it does not know of. A step does, and not the call: what
// one thread sends may overtake what another sent before it, and a PAUSE that came before the
// answer to the offer would mean nothing to the sender.
void FileTransfer::tell_pause(Transfer& transfer) {
    bool paused = false;
    {
        const std::lock_guard lock(mutex_);
        paused = transfer.status == State::Paused;
        if (transfer.finished || paused == transfer.peer_paused) {
            return;
        }
        transfer.peer_paused = paused;
    }
    send(transfer.peer, message(paused ? kPause : kResume, transfer.id));
}

// The digest covers the whole file, so what an earlier attempt left of it is read first.
Status FileTransfer::hash_prefix(Transfer& transfer) {
    std::vector<std::byte> buffer(static_cast<std::size_t>(
        (std::min<std::uint64_t>)(kStepBytes, transfer.offset - transfer.hashed)));
    DEGITX_TRY_ASSIGN(const std::size_t count, transfer.file.read_at(transfer.hashed, buffer));
    if (count != buffer.size()) {
        return Error{Errc::io_error, "the file became shorter"};
    }
    transfer.hash.update(buffer);
    transfer.hashed += count;
    const std::lock_guard lock(mutex_);
    transfer.last_activity = Clock::now();
    return {};
}

// Sending

Result<std::uint64_t> FileTransfer::send_file(const PeerId& to, const std::string& path) {
    DEGITX_TRY_ASSIGN(const auto info, degitx::sys::file_info(path));
    if (info.type != FileType::file) {
        return Error{Errc::not_found, std::format("'{}' is not a file", path)};
    }
    auto transfer = std::make_shared<Outgoing>();
    transfer->name = degitx::sys::file_name(path);
    transfer->path = path;
    transfer->files.push_back({.relative_path = transfer->name, .size = info.size});
    return offer(to, transfer);
}

Result<std::uint64_t> FileTransfer::send_directory(const PeerId& to, const std::string& path) {
    DEGITX_TRY_ASSIGN(const auto info, degitx::sys::file_info(path));
    if (info.type != FileType::directory) {
        return Error{Errc::not_found, std::format("'{}' is not a directory", path)};
    }
    DEGITX_TRY_ASSIGN(degitx::sys::FileTree tree, degitx::sys::list_files(path));
    for (const std::string& skipped : tree.skipped) {
        DEGITX_LOG_WARN(kLogFileTransfer, "Not sending '{}': neither a file nor a link to one",
                        skipped);
    }
    auto transfer = std::make_shared<Outgoing>();
    transfer->name = degitx::sys::file_name(path);
    transfer->path = path;
    transfer->is_directory = true;
    for (degitx::sys::TreeFile& file : tree.files) {
        transfer->files.push_back(
            {.relative_path = std::move(file.relative_path), .size = file.size});
    }
    return offer(to, transfer);
}

std::uint64_t FileTransfer::offer(const PeerId& to, const std::shared_ptr<Outgoing>& transfer) {
    transfer->peer = to;
    for (const FileEntry& file : transfer->files) {
        transfer->total_bytes += file.size;
    }
    {
        const std::lock_guard lock(mutex_);
        transfer->id = next_id_++;
        add(transfer);
    }
    Bytes out = message(kOffer, transfer->id);
    out.push_back(transfer->is_directory ? 1 : 0);
    degitx::append_be<std::uint64_t>(out, transfer->total_bytes);
    append_name(out, transfer->name);
    degitx::append_be(out, static_cast<std::uint32_t>(transfer->files.size()));
    for (const FileEntry& file : transfer->files) {
        append_name(out, file.relative_path);
        degitx::append_be<std::uint64_t>(out, file.size);
    }
    send(to, out);
    DEGITX_LOG_INFO(kLogFileTransfer, "Send [{}] offered: '{}', {} file(s), {} B", transfer->id,
                    transfer->name, transfer->files.size(), transfer->total_bytes);
    return transfer->id;
}

bool FileTransfer::may_send(const Outgoing& transfer) const {
    // What says no here wakes the transfer when it changes: on_peer_writable, a PROGRESS, a resume.
    if (!network_->peer_writable(transfer.peer)) {
        return false;
    }
    const std::lock_guard lock(mutex_);
    return transfer.status == State::Active &&
           transfer.bytes_done - transfer.confirmed < config_.window_bytes;
}

bool FileTransfer::send_some(Outgoing& t) {
    tell_pause(t);
    Bytes buffer;
    for (std::size_t done = 0; t.current < t.files.size(); done += kFileCost) {
        const std::uint64_t size = t.files[t.current].size;
        do {
            if (done >= kStepBytes) {
                return true;
            }
            if (!may_send(t)) {
                return false;
            }
            if (size == 0) {
                break;
            }
            if (!t.file.is_open()) {
                auto opened = File::open(t.path_of(t.current), OpenMode::read);
                if (!opened) {
                    return fail(t, opened.error().message());
                }
                t.file = *std::move(opened);
            }
            if (t.hashed < t.offset) {
                const Status hashed = hash_prefix(t);
                return hashed || fail(t, hashed.error().message());
            }
            const Result<std::size_t> sent = send_chunk(t, buffer);
            if (!sent) {
                return fail(t, sent.error().message());
            }
            done += *sent;
        } while (t.offset < size);

        Bytes out = message(kFileEnd, t.id, 4 + Sha256Digest{}.size());
        degitx::append_be(out, static_cast<std::uint32_t>(t.current));
        degitx::append_bytes(out, t.hash.finish());
        send(t.peer, out);
        t.next_file();
        const std::lock_guard lock(mutex_);
        ++t.files_done;
        t.last_activity = Clock::now();
    }
    return false; // the receiver has the last word: COMPLETE
}

// The next chunk of the open file; its size. `buffer` is kept from one to the next.
Result<std::size_t> FileTransfer::send_chunk(Outgoing& t, Bytes& buffer) {
    constexpr std::size_t kDataAt = kHeaderSize + 4 + 8;
    const auto size = static_cast<std::size_t>(
        (std::min<std::uint64_t>)(config_.chunk_size, t.files[t.current].size - t.offset));
    buffer.resize(kDataAt + size);
    buffer[0] = kChunk;
    degitx::write_be<std::uint64_t>(&buffer[1], t.id);
    degitx::write_be(&buffer[kHeaderSize], static_cast<std::uint32_t>(t.current));
    degitx::write_be<std::uint64_t>(&buffer[kHeaderSize + 4], t.offset);

    const std::span<std::byte> data = std::as_writable_bytes(std::span(buffer).subspan(kDataAt));
    DEGITX_TRY_ASSIGN(const std::size_t count, t.file.read_at(t.offset, data));
    if (count != size) {
        return Error{Errc::io_error, std::format("'{}' became shorter", t.path_of(t.current))};
    }
    t.hash.update(data);
    t.offset += size;
    t.hashed = t.offset;
    {
        // Before it is sent: the PROGRESS for it may be here at once.
        const std::lock_guard lock(mutex_);
        t.bytes_done += size;
        t.last_activity = Clock::now();
        stats_.bytes_sent += size;
    }
    send(t.peer, buffer);
    report_progress(t);
    return size;
}

// Receiving

Status FileTransfer::accept(const PeerId& from, std::uint64_t id, const std::string& path) {
    return accept(from, id, path, nullptr);
}

Status FileTransfer::accept_resume(const PeerId& from, std::uint64_t id, const std::string& path,
                                   const std::string& partial_path) {
    if (partial_path.empty()) {
        return Error{Errc::invalid_argument, "no partial file to resume from"};
    }
    // The finished file is moved over whatever is at the destination.
    if (partial_path == path) {
        return Error{Errc::invalid_argument, "the partial file must not be the destination"};
    }
    return accept(from, id, path, &partial_path);
}

Status FileTransfer::accept(const PeerId& from, std::uint64_t id, const std::string& path,
                            const std::string* partial_path) {
    const std::lock_guard lock(mutex_);
    Incoming* const transfer = find_incoming(from, id);
    if (transfer == nullptr) {
        return no_transfer(id);
    }
    if (partial_path != nullptr && transfer->is_directory) {
        return Error{Errc::unsupported, "only a single-file transfer can be resumed"};
    }
    if (transfer->status != State::Pending) {
        return Error{Errc::invalid_state, std::format("transfer {} was answered already", id)};
    }
    transfer->path = path;
    if (partial_path != nullptr) {
        transfer->partial_path = *partial_path;
    }
    transfer->status = State::Active;
    transfer->last_activity = Clock::now();
    wake(*transfer); // prepare() answers the sender
    return {};
}

Status FileTransfer::reject(const PeerId& from, std::uint64_t id) {
    {
        const std::lock_guard lock(mutex_);
        Incoming* const transfer = find_incoming(from, id);
        if (transfer == nullptr) {
            return no_transfer(id);
        }
        transfer->rejected = true;
        finish(*transfer, State::Cancelled, "rejected");
    }
    send(from, response(id, false));
    return {};
}

// Makes the directories, looks at what there is already, and only then answers the offer.
bool FileTransfer::prepare(Incoming& t) {
    // A directory that cannot be made is found out, with its reason, by the first write.
    for (const std::string_view directory :
         {std::string_view(config_.temp_directory), degitx::sys::parent_path(t.partial_path),
          t.is_directory ? std::string_view(t.path) : std::string_view()}) {
        if (directory.empty()) {
            continue;
        }
        if (const Status made = degitx::sys::create_directories(directory); !made) {
            DEGITX_LOG_WARN(kLogFileTransfer, "{}", made.error().message());
        }
    }

    Bytes answer = response(t.id, true);
    if (!t.partial_path.empty()) {
        const auto partial = degitx::sys::file_info(t.partial_path);
        // One as long as the file is not the beginning of it: a finished download of something
        // else, or wreckage.
        if (partial && partial->size > 0 && partial->size < t.files[0].size) {
            auto opened = File::open(t.partial_path, OpenMode::read_write);
            if (!opened) {
                return fail(t, opened.error().message());
            }
            t.file = *std::move(opened);
            t.temp_path = t.partial_path;
            t.continued_at = t.offset = t.confirmed = partial->size;
            degitx::append_be<std::uint64_t>(answer, t.offset);
        }
    }
    t.prepared = true;
    {
        const std::lock_guard lock(mutex_);
        t.bytes_done = t.offset;
    }
    send(t.peer, answer);
    DEGITX_LOG_INFO(kLogFileTransfer, "Receive [{}] accepted: '{}', from byte {}", t.id, t.path,
                    t.offset);
    if (t.files.empty()) {
        return complete_transfer(t);
    }
    return true;
}

bool FileTransfer::receive_some(Incoming& t) {
    if (!t.prepared) {
        return prepare(t);
    }
    tell_pause(t);
    if (t.hashed < t.offset) {
        const Status hashed = hash_prefix(t);
        if (!hashed) {
            t.keep_partial = false; // of no use to the next attempt either
            return fail(t, std::format("the partial file: {}", hashed.error().message()));
        }
        return true;
    }

    std::vector<Piece> pieces;
    {
        const std::lock_guard lock(mutex_);
        for (std::size_t taken = 0; taken < kStepBytes && !t.queue.empty();) {
            const std::size_t cost = t.queue.front().cost();
            taken += cost + (t.queue.front().digest ? kFileCost : 0);
            t.queued -= cost;
            pieces.push_back(std::move(t.queue.front()));
            t.queue.pop_front();
        }
    }
    for (const Piece& piece : pieces) {
        if (!(piece.digest ? end_file(t, piece) : write(t, piece))) {
            return false;
        }
    }

    std::uint64_t received = 0;
    {
        const std::lock_guard lock(mutex_);
        if (!t.queue.empty()) {
            return true;
        }
        received = t.bytes_done;
    }
    // All there is: the sender may be waiting for the word, whatever its window.
    if (received > t.confirmed) {
        confirm(t, received);
    }
    return false;
}

bool FileTransfer::write(Incoming& t, const Piece& chunk) {
    if (t.current >= t.files.size() || chunk.file != t.current) {
        return fail(t, "a chunk of another file than the next");
    }
    // A sender that cannot continue sends the file from its beginning. So the partial is dropped:
    // it was not continued, but nothing is wrong.
    if (chunk.offset == 0 && t.continued_at > 0 && t.offset == t.continued_at) {
        DEGITX_LOG_INFO(kLogFileTransfer, "Receive [{}] starts over: the sender cannot continue",
                        t.id);
        t.file = File();
        t.hash.reset();
        t.continued_at = t.offset = t.hashed = t.confirmed = 0;
        const std::lock_guard lock(mutex_);
        t.bytes_done = 0;
    }
    if (chunk.offset != t.offset) {
        return fail(t, std::format("a chunk at {} where {} was next", chunk.offset, t.offset));
    }
    if (chunk.data.empty() || chunk.data.size() > t.files[t.current].size - t.offset) {
        return fail(t, "a chunk of a wrong size");
    }

    if (!t.file.is_open()) {
        // The sender's whole PeerId, since every node's first transfer is 1; and the index.
        t.temp_path = !t.partial_path.empty()
                          ? t.partial_path
                          : degitx::sys::join_path(
                                config_.temp_directory,
                                std::format("{}.{}.{}.part", t.peer.to_hex(), t.id, t.current));
        // What an earlier one left there would stay as the tail of a shorter file.
        remove_if_exists(t.temp_path);
        auto opened = File::open(t.temp_path, OpenMode::read_write);
        if (!opened) {
            return fail(t, opened.error().message());
        }
        t.file = *std::move(opened);
    }
    const std::span<const std::byte> data = std::as_bytes(std::span(chunk.data));
    if (const Status written = t.file.write_at(t.offset, data); !written) {
        return fail(t, std::format("writing '{}': {}", t.temp_path, written.error().message()));
    }
    t.hash.update(data);
    t.offset += data.size();
    t.hashed = t.offset;

    std::uint64_t received = 0;
    {
        const std::lock_guard lock(mutex_);
        if (t.finished) {
            return false;
        }
        t.bytes_done += data.size();
        t.last_activity = Clock::now();
        stats_.bytes_received += data.size();
        received = t.bytes_done;
    }
    if (received - t.confirmed >=
        (std::min)(config_.progress_interval, (std::max)(config_.window_bytes / 2, 1U))) {
        confirm(t, received);
    }
    report_progress(t);
    return true;
}

void FileTransfer::confirm(Incoming& t, std::uint64_t received) {
    t.confirmed = received;
    Bytes out = message(kProgress, t.id, 8);
    degitx::append_be<std::uint64_t>(out, received);
    send(t.peer, out);
}

bool FileTransfer::end_file(Incoming& t, const Piece& end) {
    if (t.current >= t.files.size() || end.file != t.current ||
        t.offset != t.files[t.current].size) {
        return fail(t, "the end of a file before all of it");
    }
    if (end.digest != to_uint8(t.hash.finish()) && config_.verify_integrity) {
        // What is on the disk is not this file, nor the beginning of it.
        t.keep_partial = false;
        return fail(t, std::format("SHA-256 mismatch for '{}'", t.files[t.current].relative_path));
    }
    if (const Status placed = place(t); !placed) {
        return fail(t, placed.error().message());
    }
    t.temp_path.clear();
    t.continued_at = 0;
    t.next_file();
    {
        const std::lock_guard lock(mutex_);
        ++t.files_done;
        t.last_activity = Clock::now();
    }
    report_progress(t);
    return t.current < t.files.size() || complete_transfer(t);
}

// Moves the file received to where it goes.
Status FileTransfer::place(Incoming& t) {
    const std::string path = t.path_of(t.current);
    if (t.files[t.current].size == 0) { // no chunk came, so there is nothing to move
        if (!t.partial_path.empty()) {
            remove_if_exists(t.partial_path);
        }
        DEGITX_TRY(make_parent(path));
        return degitx::sys::write_file(path, "");
    }
    // Closed first: a write that fails late (on a network file system) fails here.
    DEGITX_TRY(t.file.close());
    DEGITX_TRY(make_parent(path));
    return move_file(t.temp_path, path);
}

bool FileTransfer::complete_transfer(Incoming& t) {
    if (end(t, State::Completed)) {
        send(t.peer, complete(t.id, true));
    }
    return false;
}

// Messages, on a network thread

void FileTransfer::on_message(const PeerId& from, ByteView payload) {
    degitx::ByteReader in(payload.as_bytes());
    const auto op = in.read_be<std::uint8_t>();
    const auto id = in.read_be<std::uint64_t>();
    if (!op || !id) {
        return;
    }
    switch (*op) {
    case kOffer:
        if (auto offer = read_offer(in)) {
            offer->from = from;
            offer->id = *id;
            handle_offer(*offer);
        } else {
            DEGITX_LOG_WARN(kLogFileTransfer, "Malformed offer {} from {}", *id, from.short_hex());
        }
        return;
    case kResponse:
        if (const auto accepted = in.read_be<std::uint8_t>()) {
            handle_response(from, *id, *accepted != 0, in.read_be<std::uint64_t>().value_or(0));
        }
        return;
    case kChunk: {
        const auto file = in.read_be<std::uint32_t>();
        const auto offset = in.read_be<std::uint64_t>();
        if (file && offset) {
            const ByteView data = to_uint8(in.remaining_bytes());
            handle_piece(from, *id,
                         {.file = *file, .offset = *offset, .data = data.to_bytes(), .digest = {}});
        }
        return;
    }
    case kFileEnd: {
        const auto file = in.read_be<std::uint32_t>();
        const auto sha = in.read_bytes(Sha256Digest{}.size());
        if (file && sha) {
            Sha256Digest digest{};
            std::ranges::copy(to_uint8(*sha), digest.begin());
            handle_piece(from, *id, {.file = *file, .offset = 0, .data = {}, .digest = digest});
        }
        return;
    }
    case kProgress:
        if (const auto received = in.read_be<std::uint64_t>()) {
            handle_progress(from, *id, *received);
        }
        return;
    case kComplete:
        if (const auto ok = in.read_be<std::uint8_t>()) {
            const std::lock_guard lock(mutex_);
            if (Outgoing* const transfer = find_outgoing(from, *id)) {
                finish(*transfer, *ok != 0 ? State::Completed : State::Failed,
                       "the receiver gave up");
            }
        }
        return;
    case kCancel: {
        const std::lock_guard lock(mutex_);
        for (const Direction direction : {Direction::Sending, Direction::Receiving}) {
            if (Transfer* const transfer = find(from, direction, *id)) {
                finish(*transfer, State::Cancelled, "cancelled by the peer");
            }
        }
        return;
    }
    case kPause:
    case kResume: {
        const std::lock_guard lock(mutex_);
        for (const Direction direction : {Direction::Sending, Direction::Receiving}) {
            if (Transfer* const transfer = find(from, direction, *id)) {
                static_cast<void>(turn(*transfer, *op == kPause, true)); // if it can be
            }
        }
        return;
    }
    default:
        return;
    }
}

void FileTransfer::handle_offer(const Offer& offer) {
    if (const std::string wrong = objection(offer); !wrong.empty()) {
        DEGITX_LOG_WARN(kLogFileTransfer, "Rejecting offer {} from {}: {}", offer.id,
                        offer.from.short_hex(), wrong);
        send(offer.from, response(offer.id, false));
        return;
    }
    auto transfer = std::make_shared<Incoming>();
    transfer->peer = offer.from;
    transfer->id = offer.id;
    transfer->name = offer.name;
    transfer->is_directory = offer.is_directory;
    transfer->files = offer.files;
    transfer->total_bytes = offer.size;
    {
        const std::lock_guard lock(mutex_);
        if (find_incoming(offer.from, offer.id) != nullptr) {
            return; // said twice
        }
        add(transfer);
    }
    if (offer_handler_) {
        offer_handler_(offer);
    } else {
        static_cast<void>(reject(offer.from, offer.id)); // gone already is as good
    }
}

void FileTransfer::handle_response(const PeerId& from, std::uint64_t id, bool accepted,
                                   std::uint64_t start) {
    const std::lock_guard lock(mutex_);
    Outgoing* const transfer = find_outgoing(from, id);
    if (transfer == nullptr) {
        return;
    }
    if (!accepted) {
        finish(*transfer, State::Failed, "rejected");
        return;
    }
    if (transfer->status != State::Pending) {
        return; // a second answer moves nothing
    }
    // Only one file has a place to continue at. No step was made yet, so its part is free.
    if (!transfer->is_directory && start < transfer->total_bytes) {
        transfer->offset = transfer->bytes_done = transfer->confirmed = start;
    }
    transfer->status = State::Active;
    transfer->last_activity = Clock::now();
    wake(*transfer);
}

void FileTransfer::handle_piece(const PeerId& from, std::uint64_t id, Piece piece) {
    {
        const std::lock_guard lock(mutex_);
        Incoming* const transfer = find_incoming(from, id);
        if (transfer == nullptr || transfer->status == State::Pending) {
            return;
        }
        transfer->queued += piece.cost();
        if (transfer->queued <= kMaxQueued) {
            transfer->last_activity = Clock::now();
            transfer->queue.push_back(std::move(piece));
            wake(*transfer);
            return;
        }
        finish(*transfer, State::Failed, "the sender does not wait for the disk");
    }
    send(from, complete(id, false));
}

void FileTransfer::handle_progress(const PeerId& from, std::uint64_t id, std::uint64_t received) {
    const std::lock_guard lock(mutex_);
    Outgoing* const transfer = find_outgoing(from, id);
    if (transfer == nullptr) {
        return;
    }
    // The peer's word: not more than was sent.
    transfer->confirmed =
        (std::max)(transfer->confirmed, (std::min)(received, transfer->bytes_done));
    transfer->last_activity = Clock::now();
    wake(*transfer);
}

void FileTransfer::fail_all(const PeerId& peer) {
    const std::lock_guard lock(mutex_);
    for (auto it = first_with(peer);
         it != transfers_.end() && std::get<PeerId>(it->first) == peer;) {
        Transfer& transfer = *it->second;
        ++it;
        finish(transfer, State::Failed, "the peer disconnected");
    }
}

// Control

Status FileTransfer::cancel(const PeerId& peer, std::uint64_t id) {
    bool found = false;
    {
        const std::lock_guard lock(mutex_);
        for (const Direction direction : {Direction::Sending, Direction::Receiving}) {
            if (Transfer* const transfer = find(peer, direction, id)) {
                finish(*transfer, State::Cancelled, "cancelled");
                found = true;
            }
        }
    }
    if (!found) {
        return no_transfer(id);
    }
    send(peer, message(kCancel, id));
    return {};
}

Status FileTransfer::pause(const PeerId& peer, std::uint64_t id) {
    return control(peer, id, true);
}

Status FileTransfer::resume(const PeerId& peer, std::uint64_t id) {
    return control(peer, id, false);
}

Status FileTransfer::control(const PeerId& peer, std::uint64_t id, bool pause) {
    const std::lock_guard lock(mutex_);
    Transfer* const sending = find_outgoing(peer, id);
    Transfer* const receiving = find_incoming(peer, id);
    if (sending == nullptr && receiving == nullptr) {
        return no_transfer(id);
    }
    const bool turned = (sending != nullptr && turn(*sending, pause, false)) ||
                        (receiving != nullptr && turn(*receiving, pause, false));
    if (!turned) {
        return Error{Errc::invalid_state,
                     std::format("transfer {} is not {}", id, pause ? "running" : "paused")};
    }
    return {}; // its next step tells the peer
}

// Pauses or resumes it; false if it is not in a state to. With mutex_ held.
bool FileTransfer::turn(Transfer& transfer, bool pause, bool by_peer) {
    if (by_peer && transfer.status != State::Pending) {
        transfer.peer_paused = pause; // so it need not be told
    }
    if (transfer.status != (pause ? State::Active : State::Paused)) {
        return false;
    }
    transfer.status = pause ? State::Paused : State::Active;
    transfer.last_activity = Clock::now();
    wake(transfer);
    return true;
}

// Ends what stands still. Runs while there are transfers.
async::Task<void> FileTransfer::expire() {
    while (co_await async::sleep_for(kExpiryInterval)) {
        std::vector<std::pair<PeerId, Bytes>> messages;
        {
            const std::lock_guard lock(mutex_);
            if (transfers_.empty()) {
                expiring_ = false;
                co_return;
            }
            const Clock::time_point now = Clock::now();
            for (auto it = transfers_.begin(); it != transfers_.end();) {
                Transfer& transfer = *it->second;
                ++it;
                const bool pending = transfer.status == State::Pending;
                const std::chrono::seconds limit(pending ? config_.offer_timeout_secs
                                                         : config_.transfer_timeout_secs);
                if (transfer.status == State::Paused || limit == 0s ||
                    now - transfer.last_activity <= limit) {
                    continue;
                }
                if (transfer.direction == Direction::Sending) {
                    messages.emplace_back(transfer.peer, message(kCancel, transfer.id));
                } else if (pending) { // ignored by the application, which is as good as rejected
                    transfer.rejected = true;
                    messages.emplace_back(transfer.peer, response(transfer.id, false));
                } else {
                    messages.emplace_back(transfer.peer, complete(transfer.id, false));
                }
                finish(transfer, State::Failed, "timed out");
            }
        }
        for (const auto& [peer, out] : messages) {
            send(peer, out);
        }
    }
}

} // namespace librats
