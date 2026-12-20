#pragma once

/**
 * @file client.h
 * @brief The BitTorrent session: owns the reactor, the listen socket and the
 *        set of torrents, and brokers peer connections between them.
 *
 * Client is the top-level handle an application drives. It accepts incoming peers
 * and routes each (by the info-hash in its handshake) to the matching Torrent;
 * it dials outgoing peers on a Torrent's behalf. All connections are owned here
 * in one pool and reaped once closed, so torrents only ever hold raw pointers.
 *
 * Lifecycle: open() wires up the listener and timers on the reactor thread;
 * start() additionally runs the reactor on its own thread. Tests instead pump
 * reactor().run_one() so everything stays single-threaded and deterministic.
 */

#include "librats/util/rats_export.h"
#include "librats/bittorrent/peer_connection.h"
#include "librats/bittorrent/reactor.h"
#include "librats/bittorrent/utp_manager.h"
#include "librats/bittorrent/torrent.h"
#include "librats/bittorrent/torrent_info.h"
#include "librats/bittorrent/tracker.h"
#include "librats/bittorrent/types.h"
#include "librats/core/types.h"
#include "librats/dht/dht.h"

#include <degitx/async/thread_pool.hpp>
#include <degitx/net/tcp.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace librats::bittorrent {

/// A thread-safe snapshot of one torrent's state. Produced by Client::torrent_status
/// on the reactor thread so callers on any thread get a consistent view without
/// touching the (lock-free, reactor-owned) Torrent directly.
struct TorrentStatus {
    struct File { std::string path; std::int64_t size = 0; };

    bool          exists       = false;  ///< false if no such torrent (rest is default)
    std::string   name;
    bool          has_metadata = false;
    bool          is_complete  = false;
    bool          paused       = false;
    double        progress     = 0.0;    ///< 0..1
    std::uint64_t total_size   = 0;
    std::uint64_t downloaded   = 0;
    std::uint64_t uploaded     = 0;
    std::size_t   num_peers    = 0;
    std::vector<File> files;             ///< populated once metadata is known
};

class RATS_API Client final : public TorrentHost {
public:
    struct Config {
        std::uint16_t listen_port    = 6881;   ///< 0 = ephemeral
        std::string   download_path;           ///< default save directory
        std::string   peer_id_prefix = "-LR0001-";
        /// How long an outbound TCP connect may stay pending before we give up on
        /// the address. Without a deadline of our own, the only thing that ever
        /// abandons an unreachable peer is the OS SYN retry — ~21 s on Windows,
        /// longer still on Linux — and for all that time the peer sits `connecting`
        /// in the PeerList: not retried, not penalised, holding a socket. Most DHT
        /// peers are behind a NAT with no forwarded TCP port, so a magnet has to
        /// work through a lot of dead addresses before it reaches one that answers;
        /// this bound is what decides how many it gets through. Matches
        /// libtorrent's peer_connect_timeout default.
        std::chrono::milliseconds connect_timeout{std::chrono::seconds(15)};

        /// How we dial. Enabled (the default, as in libtorrent) alternates per
        /// attempt starting with MSE, so a peer that refuses obfuscation is still
        /// reached on its next turn and one that refuses plaintext — a large and
        /// growing part of the swarm — is reached at all.
        EncPolicy out_enc_policy = EncPolicy::Enabled;
        /// What we accept. Enabled takes both; Forced turns away plaintext peers;
        /// Disabled turns away obfuscated ones.
        EncPolicy in_enc_policy  = EncPolicy::Enabled;

        /// Dial peers over uTP (BEP 29) when they look like they support it. On by
        /// default, as in every modern client: it is what keeps a saturated swarm
        /// from making the rest of the user's connection unusable, and most of the
        /// swarm now answers UDP more readily than TCP. A peer that does not answer
        /// costs exactly one round trip before we fall back (see
        /// PeerList::note_utp_dial_failed).
        bool enable_outgoing_utp = true;
        /// Answer inbound uTP connections. Off means we still dial out over uTP but
        /// never accept — the equivalent of a firewalled UDP port.
        bool enable_incoming_utp = true;
        /// Dial peers over TCP. Turning it off makes uTP the only outgoing
        /// transport, which is only sensible on a link where TCP is the problem.
        bool enable_outgoing_tcp = true;
    };

    Client();
    explicit Client(Config config);
    ~Client() override;

    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    /// Wire up the listener + housekeeping timers. Must run on the reactor thread
    /// (call directly before pumping in tests, or via start()).
    void open();
    /// open() + run the reactor on a background thread.
    void start();
    /// Stop every torrent and the reactor (joining its thread). Returns once what
    /// was downloaded is on the disk and the trackers know that we are gone, which
    /// they get two seconds for. Not from a callback of this client's.
    void stop();

    bool          is_running()  const noexcept { return opened_; }
    std::uint16_t listen_port() const noexcept override { return actual_port_; }
    /// The port the uTP mux actually got, or 0 if there is none. Normally equal to
    /// listen_port(); it differs when that number's UDP half was already taken, in
    /// which case uTP can dial out but nothing can dial in over it.
    std::uint16_t utp_port() const noexcept { return utp_.port(); }
    Reactor&      reactor() noexcept { return reactor_; }

    Torrent* add_torrent(const TorrentInfo& info, const std::string& save_path = "");
    /// Add a magnet link — the torrent starts metadata-less and fetches its info
    /// dict from peers (BEP 9) before downloading.
    Torrent* add_magnet(const std::string& magnet_uri, const std::string& save_path = "");
    /// Like add_magnet, but first loads any resume file saved next to @p save_path
    /// (see Torrent::try_load_resume_data) so a previously-downloaded torrent
    /// resumes its pieces — and, if the resume file embeds the info dict, skips the
    /// metadata re-fetch entirely. Used to restore torrents across restarts.
    Torrent* add_magnet_resumed(const std::string& magnet_uri, const std::string& save_path = "");
    /// Add a torrent and apply saved resume state (trusts the recorded pieces).
    Torrent* add_torrent_with_resume(const TorrentInfo& info, const ResumeData& resume,
                                     const std::string& save_path = "");
    /// Add a freshly-created torrent whose files already exist at @p save_path,
    /// trusting every piece so it starts seeding without re-hashing.
    Torrent* add_torrent_for_seeding(const TorrentInfo& info, const std::string& save_path);
    /// Load a .torrent file from disk and add it. Returns nullptr if the file
    /// cannot be read or parsed. Convenience over TorrentInfo::from_file + add_torrent.
    Torrent* add_torrent_file(const std::string& path, const std::string& save_path = "");
    Torrent* get_torrent(const InfoHash& info_hash);

    /// Called once with the metadata of a torrent, or with an empty one and why not.
    /// On the reactor thread: it must neither block nor stop the client.
    using MetadataCallback =
        std::function<void(const TorrentInfo& info, bool success, const std::string& error)>;
    /// Get the info dict of a torrent (BEP 9) from its peers: from @p peer if given,
    /// and from those the DHT knows. A torrent that is not here is only here for as
    /// long as this takes, and is not downloaded; one that is here stays. Adding the
    /// torrent meanwhile is fine, and the callback still comes. Any thread.
    void     fetch_metadata(const InfoHash& info_hash, std::optional<Address> peer,
                            std::chrono::milliseconds timeout, MetadataCallback callback);

    void     remove_torrent(const InfoHash& info_hash, bool delete_files = false);
    std::vector<Torrent*> torrents();
    /// Persist resume data for every torrent to its default path.
    void     save_all_resume_data();

    // ---- thread-safe control / inspection (marshalled onto the reactor) ----
    // Prefer these over reaching into a Torrent* from another thread: Torrent state
    // is lock-free and reactor-owned, so it must only be touched on the reactor.

    /// Consistent snapshot of one torrent (exists=false if not found).
    TorrentStatus torrent_status(const InfoHash& info_hash);
    /// Thread-safe copy of a loaded torrent's full metadata, or nullopt when the
    /// torrent is unknown or its metadata hasn't arrived yet. Marshalled onto the
    /// reactor, so it is safe to call from any thread — unlike get_torrent(), which
    /// hands back a reactor-owned Torrent* that must not be touched off-thread.
    std::optional<TorrentInfo> torrent_metadata(const InfoHash& info_hash);
    /// Pause / resume a torrent without re-hashing (see Torrent::pause).
    void          pause_torrent(const InfoHash& info_hash);
    void          resume_torrent(const InfoHash& info_hash);
    /// Persist one torrent's resume data to its default path. Returns false if the
    /// torrent is unknown or the write failed.
    bool          save_resume_data(const InfoHash& info_hash);

    // ---- aggregate stats (for status lines / UI) ----
    std::size_t   num_torrents() const noexcept { return torrents_.size(); }
    /// Outbound connects still waiting on the TCP handshake. Reactor-thread only;
    /// exposed so a caller (and the tests for the connect deadline) can see that a
    /// dead address is actually being reclaimed rather than held forever.
    std::size_t   num_pending_connects() const noexcept { return dials_.size(); }
    std::size_t   total_peers()  const;
    /// Swarm-wide transfer rates in bytes/sec, sampled once per second by the
    /// housekeeping timer. Atomic so they can be read from another thread.
    std::uint64_t total_download_rate() const noexcept { return down_rate_.load(std::memory_order_relaxed); }
    std::uint64_t total_upload_rate()   const noexcept { return up_rate_.load(std::memory_order_relaxed); }

    /// Share an externally-owned DHT for peer discovery (e.g. the node's). Its
    /// lifetime is the caller's; Client never starts or stops it.
    void       set_external_dht(DhtClient* dht) noexcept { dht_ = dht; }
    DhtClient* get_dht_client() const noexcept { return dht_; }

    // ---- TorrentHost ----
    void          connect_peer(Torrent& torrent, const PeerList::Address& peer) override;
    const PeerId& peer_id() const override { return peer_id_; }
    void          find_peers_via_dht(const InfoHash& info_hash,
                                     std::function<void(const std::string& ip, std::uint16_t port)> on_peer) override;
    void          announce_to_dht(const InfoHash& info_hash, std::uint16_t port,
                                  std::function<void(const std::string& ip, std::uint16_t port)> on_peer = {}) override;
    void          announce_to_trackers(const std::vector<std::string>& trackers, const TrackerRequest& request,
                                       const Trackers::Answered& answered) override;
    degitx::async::ThreadPool& disk_pool() override;
    void          on_metadata(Torrent& torrent) override;

    /// Largest number of peer connections (in + out) the session will hold at once.
    /// Beyond this, inbound sockets are accepted and immediately closed so a flood
    /// of incoming connections can't exhaust memory / file descriptors.
    static constexpr std::size_t kMaxConnections = 200;

private:
    void open_listener();
    void on_accept();
    /// Build the resolver + stream-key pair every inbound connection needs, and
    /// wrap @p link in a PeerConnection. Shared by the TCP and uTP accept paths,
    /// which differ in nothing but how the bytes arrive.
    void adopt_inbound(std::unique_ptr<PeerLink> link, std::string ip, std::uint16_t port);
    /// An inbound uTP stream completed its handshake; give it a PeerConnection.
    void on_utp_accept(utp::Stream& stream);
    /// Dial @p peer over uTP. Returns false if uTP is unavailable, so the caller
    /// falls back to TCP.
    bool connect_peer_utp(Torrent& torrent, const PeerList::Address& peer, DialOptions opts);
    void connect_peer_tcp(Torrent& torrent, const PeerList::Address& peer, DialOptions opts);
    void on_connected(std::uint64_t dial, IoEvents events);
    /// Everything stop() undoes on the reactor. @p idle is called once the trackers
    /// have been told, which may be at once.
    void close_all(std::function<void()> idle);
    Trackers& trackers();
    /// Should this dial be obfuscated? Policy decides outright unless it is
    /// Enabled, in which case the peer's own alternation does.
    bool dial_encrypted(bool prefer_encrypted) const noexcept;
    /// MSE stream-key resolver handed to every inbound connection: try each
    /// torrent we hold against the obfuscated hash the peer sent.
    bool resolve_mse_skey(const std::uint8_t* obfuscated, const std::uint8_t* req3_hash,
                          InfoHash& out) const;
    void schedule_reap();
    void reap_closed();
    void sample_rates();  ///< recompute down_rate_/up_rate_ from per-torrent byte counters

    // Run @p f on the reactor thread and return its result. Executed inline when
    // already on the reactor thread or when the reactor isn't running its own
    // thread yet (tests pump run_one); otherwise posted and waited on. This makes
    // the public mutators below safe to call from any thread (C2).
    template <class F>
    std::invoke_result_t<F> run_on_reactor(F f) {
        using R = std::invoke_result_t<F>;
        if (reactor_.on_reactor_thread() || !reactor_.running()) return f();
        std::promise<R> prom;
        auto fut = prom.get_future();
        reactor_.post([&] {
            if constexpr (std::is_void_v<R>) { f(); prom.set_value(); }
            else                             { prom.set_value(f()); }
        });
        return fut.get();
    }

    // Unsynchronised implementations — only ever run on the reactor thread (either
    // directly in the single-threaded/test path or via run_on_reactor()).
    Torrent* add_torrent_impl(const TorrentInfo& info, const std::string& save_path);
    Torrent* add_magnet_impl(const std::string& magnet_uri, const std::string& save_path, bool resume);
    Torrent* add_torrent_with_resume_impl(const TorrentInfo& info, const ResumeData& resume,
                                          const std::string& save_path);
    void     remove_torrent_impl(const InfoHash& info_hash);
    void     drop_torrent(const InfoHash& info_hash);
    /// The torrent of that hash, if it is here to stay. One that only a
    /// fetch_metadata() brought here makes room for the one about to be added.
    Torrent* held_torrent(const InfoHash& info_hash);
    /// Start a torrent just put into torrents_.
    Torrent* launch(Torrent& torrent);

    void start_fetch(const InfoHash& info_hash, std::optional<Address> peer,
                     std::chrono::milliseconds timeout, MetadataCallback callback);
    /// End the fetches of a hash: with @p info, or with @p error where it is empty.
    void end_fetches(const InfoHash& info_hash, const TorrentInfo& info, const std::string& error);
    void end_fetch(std::uint64_t id, const TorrentInfo& info, const std::string& error);

    Reactor       reactor_;
    /// For the files of all torrents, and for the names of trackers. Started when
    /// first needed; they go before the reactor, which their work reports to.
    std::unique_ptr<degitx::async::ThreadPool> disk_pool_;
    std::unique_ptr<degitx::async::ThreadPool> lookups_;
    std::unique_ptr<Trackers>                  trackers_;
    Config        config_;
    /// The one shared UDP socket every uTP peer rides, bound to the same port as
    /// the TCP listener (see open_listener). Empty of streams — and cheap — when
    /// uTP is switched off on both sides.
    utp::Manager  utp_;
    PeerId        peer_id_;
    degitx::net::TcpListener listener_;
    std::uint16_t actual_port_  = 0;
    bool          opened_       = false;
    bool          closing_      = false;  ///< stop() is under way: nothing is added any more
    TimerId       accept_again_ = kInvalidTimerId;
    TimerId       reap_timer_   = kInvalidTimerId;

    DhtClient*    dht_ = nullptr;   ///< external, non-owning

    /// Keeps DHT callbacks from touching a torn-down Client. A get_peers traversal
    /// runs for seconds, and the shared DHT is stopped *after* us (node teardown is
    /// reverse-attach order), so a reply can land once our reactor is gone and this
    /// object destroyed — dereferencing it then is a use-after-free that hangs the
    /// DHT loop thread inside Reactor::post, and with it the DHT's own join(). Every
    /// callback we hand to the DHT captures this token by shared_ptr and does its
    /// work under `mutex` with `alive` checked; stop() clears the flag under the same
    /// mutex, so a callback either completes before teardown or does nothing at all.
    struct DhtCallbackGuard {
        std::mutex mutex;
        bool       alive = true;
    };
    std::shared_ptr<DhtCallbackGuard> dht_guard_ = std::make_shared<DhtCallbackGuard>();

    std::map<InfoHash, std::unique_ptr<Torrent>>      torrents_;
    std::vector<std::unique_ptr<PeerConnection>>      connections_;
    /// An outbound TCP connect that has not ended yet. The torrent is named by its
    /// hash: it may be removed meanwhile.
    struct Dial {
        degitx::net::TcpSocket socket;
        TimerId                deadline = kInvalidTimerId;  ///< Config::connect_timeout
        InfoHash               info_hash{};
        std::string            ip;
        std::uint16_t          port = 0;
        DialOptions            options;
    };
    std::unordered_map<std::uint64_t, Dial> dials_;
    std::uint64_t                           last_dial_ = 0;

    struct Fetch {
        InfoHash         info_hash{};
        MetadataCallback callback;
        TimerId          timeout = kInvalidTimerId;
    };
    std::map<std::uint64_t, Fetch> fetches_;       ///< in the order they were asked for
    std::uint64_t                  last_fetch_ = 0;
    std::set<InfoHash>             only_fetched_;  ///< torrents here for their metadata alone

    // Rate sampling (updated on the reactor thread once per second).
    std::atomic<std::uint64_t>            down_rate_{0};
    std::atomic<std::uint64_t>            up_rate_{0};
    std::uint64_t                         last_down_bytes_ = 0;
    std::uint64_t                         last_up_bytes_   = 0;
    std::chrono::steady_clock::time_point last_sample_{};
};

} // namespace librats::bittorrent
