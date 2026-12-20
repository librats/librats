#include "librats/bittorrent/client.h"
#include "librats/core/log.h"

#include <degitx/core/assert.hpp>

#include <algorithm>
#include <chrono>
#include <mutex>
#include <utility>

namespace librats::bittorrent {

namespace {

/// What stop() gives the trackers to hear that our torrents have stopped.
constexpr std::chrono::seconds kFarewell{2};

// Trackers' names looked up at a time. One whose DNS server does not answer keeps its thread for
// many seconds, and lists of trackers are full of names that went.
constexpr std::size_t kLookupThreads = 4;

} // namespace

Client::Client() : Client(Config{}) {}

Client::Client(Config config)
    : config_(std::move(config))
    , utp_(reactor_)
    , peer_id_(generate_peer_id(config_.peer_id_prefix)) {}

Client::~Client() {
    stop();
}

void Client::open() {
    if (opened_) return;
    opened_ = true;
    open_listener();
    schedule_reap();
}

void Client::start() {
    open();
    reactor_.start();
}

void Client::stop() {
    if (!opened_ && !trackers_ && !disk_pool_) return;
    DEGITX_CHECK_MSG(!reactor_.on_reactor_thread(),
                     "BitTorrent stopped from one of its own callbacks");
    // Disarm the DHT callbacks first: the shared DHT keeps running after us (node
    // teardown is reverse-attach order) and a get_peers reply for a torrent we are
    // about to drop would otherwise post to a destroyed reactor.
    {
        std::lock_guard<std::mutex> lock(dht_guard_->mutex);
        dht_guard_->alive = false;
    }
    std::promise<void> idle;
    std::future<void>  told = idle.get_future();
    const auto close = [&] { close_all([&idle] { idle.set_value(); }); };
    if (reactor_.running()) {
        reactor_.post(close);
        told.wait();
        reactor_.stop();
    } else {
        close();
        while (told.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
            reactor_.run_one(20);
    }
    trackers_.reset();
    disk_pool_.reset();  // once everything is written
    lookups_.reset();
    opened_  = false;
    closing_ = false;
    // Fresh token, so a Client that is start()ed again gets DHT peers delivered.
    // Safe to swap unsynchronised: the reactor thread is joined and the old token is
    // kept alive by whatever callbacks still hold it.
    dht_guard_ = std::make_shared<DhtCallbackGuard>();
}

void Client::close_all(std::function<void()> idle) {
    closing_ = true;
    for (TimerId* timer : {&reap_timer_, &accept_again_}) {
        if (*timer != kInvalidTimerId) reactor_.cancel(*timer);
        *timer = kInvalidTimerId;
    }
    while (!fetches_.empty()) end_fetch(fetches_.begin()->first, TorrentInfo{}, "shutting down");
    for (auto& [hash, t] : torrents_) {
        // Drop the traversal too: nothing consumes its result any more, and it would
        // keep hammering the DHT for a torrent that no longer exists.
        if (dht_) dht_->cancel_search(hash);
        t->stop();
    }
    torrents_.clear();
    connections_.clear();
    for (const auto& [id, dial] : dials_) reactor_.cancel(dial.deadline);
    dials_.clear();
    listener_.close();
    // After connections_, so every UtpPeerLink has already handed its stream back.
    utp_.close();
    if (trackers_) trackers_->finish(kFarewell, std::move(idle));
    else idle();
}

Trackers& Client::trackers() {
    if (!trackers_) {
        lookups_  = degitx::async::ThreadPool::create({.workers = kLookupThreads, .name = "rats-bt-dns"}).value();
        trackers_ = std::make_unique<Trackers>(reactor_.loop(), *lookups_);
    }
    return *trackers_;
}

degitx::async::ThreadPool& Client::disk_pool() {
    if (!disk_pool_)
        disk_pool_ = degitx::async::ThreadPool::create({.workers = 2, .name = "rats-bt-disk"}).value();
    return *disk_pool_;
}

void Client::announce_to_trackers(const std::vector<std::string>& trackers,
                                  const TrackerRequest& request, const Trackers::Answered& answered) {
    this->trackers().announce(trackers, request, answered);
}

void Client::open_listener() {
    const bool want_utp = config_.enable_outgoing_utp || config_.enable_incoming_utp;

    // TCP and uTP must answer on the *same* port: a peer learns one number for us
    // (from the tracker, the DHT or PEX) and has to be able to reach us with it
    // over either wire. So the pair is acquired as a pair and retried as one — and
    // which half picks the number is what decides whether the retry buys anything.
    //
    // On a fixed port nothing is picked: TCP takes the number it was given, and the
    // mux either gets the UDP half or moves aside (the DHT case — mainline serves
    // the DHT on the torrent port). On an ephemeral port the *UDP* half chooses and
    // TCP follows it, because UDP is the scarce side. An ephemeral UDP bind is by
    // construction a number nobody holds, while a TCP-chosen number is only a guess
    // about UDP — and a guess a retry cannot improve on, since the OS hands out
    // ephemeral ports in sequence: any block-shaped obstruction (a reserved range,
    // a neighbouring process's mux) takes all eight consecutive attempts with it.
    constexpr int kPairAttempts = 8;
    for (int attempt = 0; attempt < kPairAttempts; ++attempt) {
        // open(0) is idempotent, so this both opens the mux and re-reads its port.
        // A mux that cannot open at all must not cost us the TCP listener too, so
        // it falls back to TCP picking — where there is nothing left to pair with.
        const bool     udp_first = want_utp && config_.listen_port == 0 && utp_.open(0);
        const std::uint16_t want = udp_first ? utp_.port() : config_.listen_port;
        auto tcp = degitx::net::TcpListener::listen(
            reactor_.loop(), Address{.ip = IpAddress::any(IpFamily::v4), .port = want});
        const auto bound = tcp ? tcp->local_address() : Result<Address>(tcp.error());
        if (!bound) {
            DEGITX_LOG_DEBUG(kLogBtClient, "{}", bound.error().message());
            // Only the UDP-first path has anywhere to go: drop this number and let
            // the next bind choose another. On the last go keep the mux anyway —
            // dialling out still works without a listener.
            if (!udp_first || attempt + 1 == kPairAttempts) break;
            utp_.close();
            continue;
        }
        const std::uint16_t port = bound->port;
        // Keep this TCP socket when the pair came up, when a fixed port leaves us
        // nowhere to move, or when this was the last go — running out of attempts
        // must not cost us a listener we already hold. Only a retry that is really
        // going to happen may throw one away.
        if (udp_first || !want_utp || utp_.open(port) || config_.listen_port != 0
            || attempt + 1 == kPairAttempts) {
            listener_    = std::move(*tcp);
            actual_port_ = port;
            break;
        }
    }

    // The matching UDP port was taken — most often by our own DHT, which by mainline
    // convention serves the torrent port. An ephemeral one is still worth having:
    // an outgoing dial is answered on the source port of its own SYN, so it does not
    // care what that number is. Only inbound uTP needs the advertised port, and it is
    // the half we give up here. Nothing is lost by trying — with outgoing uTP off
    // there is nothing left for a mux to do, so we do not open one.
    if (want_utp && !utp_.is_open() && config_.enable_outgoing_utp) {
        if (!utp_.open(0)) {
            DEGITX_LOG_WARN(kLogBtClient, "no UDP port available — running without uTP");
        } else if (actual_port_ != 0) {
            DEGITX_LOG_WARN(kLogBtClient, "UDP port {} is held by another socket — uTP on port {} "
                            "instead: dialling out works, inbound uTP does not",
                            actual_port_, utp_.port());
        } else {
            // No listener at all, so there is no advertised number to have missed.
            DEGITX_LOG_WARN(kLogBtClient, "uTP on port {}, outgoing only", utp_.port());
        }
    }

    // Inbound uTP only means anything on the port peers are told about. On any other
    // number nothing would ever arrive, so say so rather than pretend to listen.
    const bool utp_inbound = utp_.is_open() && utp_.port() == actual_port_
                             && config_.enable_incoming_utp;
    if (utp_.is_open()) {
        utp_.set_accept_incoming(utp_inbound);
        utp_.set_accept_handler([this](utp::Stream& s) { on_utp_accept(s); });
    }

    if (!listener_.is_open()) {
        // Outgoing uTP may well be up, so this is not the end of the session — but
        // nobody can reach us, which is worth an error either way.
        DEGITX_LOG_ERROR(kLogBtClient, "failed to bind listen port {} — inbound peers disabled",
                         config_.listen_port);
        return;
    }
    if (const auto watched = listener_.watch(degitx::async::Interest::read,
                                             [this](IoEvents) { on_accept(); });
        !watched)
        DEGITX_LOG_ERROR(kLogBtClient, "{}", watched.error().message());

    DEGITX_LOG_INFO(kLogBtClient, "listening on port {}{}", actual_port_,
                    (utp_inbound ? " (TCP + uTP)" : utp_.is_open() ? " (TCP, uTP outgoing only)" : " (TCP)"));
}

void Client::on_accept() {
    using degitx::async::Interest;
    for (;;) {
        auto accepted = listener_.try_accept();
        if (!accepted) {
            // Out of descriptors, most likely. The listener stays ready, and the loop
            // would do nothing but try: let it rest.
            DEGITX_LOG_WARN(kLogBtClient, "{}", accepted.error().message());
            if (listener_.set_interest(Interest::none))
                accept_again_ = reactor_.schedule(std::chrono::milliseconds(100), [this] {
                    static_cast<void>(listener_.set_interest(Interest::read));
                });
            return;
        }
        if (!*accepted) break;  // no more for now
        degitx::net::TcpSocket socket = std::move(**accepted);
        // Cap total connections so an inbound flood can't exhaust memory / fds (H3).
        // Keep draining the accept queue, but immediately drop anything over the cap.
        if (connections_.size() >= kMaxConnections) {
            DEGITX_LOG_DEBUG(kLogBtClient, "connection cap {} reached, dropping inbound",
                             kMaxConnections);
            continue;
        }
        // Remote source endpoint (for logging / PEX). The peer's *listen* port is
        // learned later from its extended handshake; this is the ephemeral source.
        std::string ip;
        std::uint16_t port = 0;
        if (const auto from = socket.peer_address()) {
            ip   = from->ip.to_string();
            port = from->port;
        }
        adopt_inbound(std::make_unique<TcpPeerLink>(std::move(socket)), std::move(ip), port);
    }
}

void Client::adopt_inbound(std::unique_ptr<PeerLink> link, std::string ip, std::uint16_t port) {
    auto resolver = [this](const InfoHash& ih, PeerConnection::Binding& out) -> bool {
        auto it = torrents_.find(ih);
        if (it == torrents_.end() || !it->second) return false;
        out.observer   = it->second.get();
        out.num_pieces = it->second->num_pieces();
        return true;
    };
    // An inbound peer may open either protocol; the connection sniffs which and
    // enforces in_enc_policy. The stream-key resolver is what lets an obfuscated
    // peer name its torrent without ever putting the info-hash on the wire.
    mse::Handshake::SkeyResolver skey =
        [this](const std::uint8_t* obfuscated, const std::uint8_t* req3, InfoHash& out) {
            return resolve_mse_skey(obfuscated, req3, out);
        };
    DEGITX_LOG_DEBUG(kLogBtClient, "inbound connection from {}:{}", ip, port);
    auto pc = std::make_unique<PeerConnection>(reactor_, std::move(link), peer_id_,
                                               std::move(resolver), std::move(ip), port,
                                               config_.in_enc_policy, std::move(skey));
    PeerConnection* raw = pc.get();
    connections_.push_back(std::move(pc));
    raw->start();
}

void Client::on_utp_accept(utp::Stream& stream) {
    // The stream cap is the manager's; this is the session-wide connection cap. A
    // stream we refuse here is simply left without an observer, which is exactly
    // what tells the manager to reap it on its next pass.
    if (connections_.size() >= kMaxConnections) {
        DEGITX_LOG_DEBUG(kLogBtClient, "connection cap {} reached, dropping inbound uTP",
                         kMaxConnections);
        return;
    }
    const Address& from = stream.remote();
    adopt_inbound(std::make_unique<UtpPeerLink>(utp_, stream), from.ip.to_string(), from.port);
}

bool Client::dial_encrypted(bool prefer_encrypted) const noexcept {
    switch (config_.out_enc_policy) {
        case EncPolicy::Forced:   return true;
        case EncPolicy::Disabled: return false;
        case EncPolicy::Enabled:  break;
    }
    return prefer_encrypted;
}

bool Client::resolve_mse_skey(const std::uint8_t* obfuscated, const std::uint8_t* req3_hash,
                              InfoHash& out) const {
    // Linear over the session's torrents: the stream key is deliberately not
    // reversible, so guess-and-check is the only way, and a node holds few enough
    // torrents for one SHA-1 each to be nothing next to the DH that just ran.
    for (const auto& [ih, t] : torrents_) {
        if (mse::skey_matches(obfuscated, req3_hash, ih)) { out = ih; return true; }
    }
    return false;
}

void Client::connect_peer(Torrent& torrent, const PeerList::Address& peer) {
    if (connections_.size() >= kMaxConnections) {
        torrent.on_connect_failed(peer.ip, peer.port);
        return;
    }

    DialOptions opts;
    opts.obfuscate = dial_encrypted(peer.prefer_encrypted);
    // Only an alternating policy has a second encryption form to fall back to. Under
    // Forced or Disabled there is nothing else to try there, so a refusal is a plain
    // failure and the peer should serve its usual backoff.
    const bool enc_alternates = config_.out_enc_policy == EncPolicy::Enabled;

    if (config_.enable_outgoing_utp && peer.prefer_utp && utp_.is_open()) {
        // A uTP dial that never reaches a handshake is worth retrying immediately —
        // over TCP if we have it, otherwise with the other encryption form.
        opts.retry_other_form_on_failure = enc_alternates || config_.enable_outgoing_tcp;
        if (connect_peer_utp(torrent, peer, opts)) return;
    }
    if (!config_.enable_outgoing_tcp) {
        torrent.on_connect_failed(peer.ip, peer.port);
        return;
    }
    opts.retry_other_form_on_failure = enc_alternates;
    connect_peer_tcp(torrent, peer, opts);
}

bool Client::connect_peer_utp(Torrent& torrent, const PeerList::Address& peer, DialOptions opts) {
    const auto ip = IpAddress::parse(peer.ip);
    if (!ip) return false;
    utp::Stream* stream = utp_.connect(Address{*ip, peer.port});
    if (stream == nullptr) return false;

    // No pending-connect bookkeeping, unlike TCP: the stream accepts the handshake
    // bytes immediately and holds them until its SYN is answered, so there is no
    // half-open state for the Client to track. The stream's own connect timeout and
    // the connection's handshake deadline both still apply.
    auto pc = std::make_unique<PeerConnection>(reactor_,
                                               std::make_unique<UtpPeerLink>(utp_, *stream),
                                               /*outgoing=*/true, torrent.info_hash(), peer_id_,
                                               torrent.num_pieces(), &torrent,
                                               peer.ip, peer.port, opts);
    DEGITX_LOG_DEBUG(kLogBtClient, "dialing {}:{} over uTP", peer.ip, peer.port);
    PeerConnection* raw = pc.get();
    connections_.push_back(std::move(pc));
    raw->start();
    return true;
}

void Client::connect_peer_tcp(Torrent& torrent, const PeerList::Address& peer, DialOptions options) {
    const auto ip = IpAddress::parse(peer.ip);
    auto socket = ip ? degitx::net::TcpSocket::start_connect(reactor_.loop(), Address{*ip, peer.port})
                     : Result<degitx::net::TcpSocket>(ip.error());
    const std::uint64_t id = ++last_dial_;
    if (!socket || !socket->watch(degitx::async::Interest::write,
                                  [this, id](IoEvents events) { on_connected(id, events); })) {
        torrent.on_connect_failed(peer.ip, peer.port);
        return;
    }
    // Whichever of the two comes first, the deadline or the end of the connect, takes
    // the dial out of dials_, and the other finds it gone.
    const TimerId deadline = reactor_.schedule(config_.connect_timeout, [this, id] {
        const auto dial = dials_.extract(id);
        if (!dial) return;
        const Dial& late = dial.mapped();
        DEGITX_LOG_DEBUG(kLogBtClient, "connect to {}:{} timed out after {} ms", late.ip, late.port,
                         config_.connect_timeout.count());
        if (Torrent* t = get_torrent(late.info_hash)) t->on_connect_failed(late.ip, late.port);
    });
    dials_.emplace(id, Dial{std::move(*socket), deadline, torrent.info_hash(), peer.ip, peer.port,
                            options});
}

void Client::on_connected(std::uint64_t id, IoEvents events) {
    auto node = dials_.extract(id);
    if (!node) return;
    Dial& dial = node.mapped();
    reactor_.cancel(dial.deadline);
    Torrent* const t = get_torrent(dial.info_hash);
    if (t == nullptr) return;  // removed meanwhile
    if (const auto connected = dial.socket.finish_connect(events); !connected) {
        DEGITX_LOG_DEBUG(kLogBtClient, "{}:{}: {}", dial.ip, dial.port, connected.error().message());
        t->on_connect_failed(dial.ip, dial.port);
        return;
    }
    auto pc = std::make_unique<PeerConnection>(reactor_,
                                               std::make_unique<TcpPeerLink>(std::move(dial.socket)),
                                               /*outgoing=*/true, t->info_hash(), peer_id_,
                                               t->num_pieces(), t, dial.ip, dial.port, dial.options);
    PeerConnection* raw = pc.get();
    connections_.push_back(std::move(pc));
    raw->start();
}

void Client::find_peers_via_dht(const InfoHash& info_hash,
                                std::function<void(const std::string&, std::uint16_t)> on_peer) {
    if (!dht_ || !dht_->is_running()) return;
    // DhtClient delivers results on its own thread; marshal them onto the reactor.
    // Re-resolve the torrent by info-hash before invoking on_peer: the torrent may
    // have been removed between the get_peers request and its (seconds-later) reply,
    // and on_peer captures the Torrent by pointer — dereferencing it after removal is
    // a use-after-free of peer_list_ (same H10 hazard fixed in connect_peer). Removal
    // happens only on the reactor thread, so a torrent present here stays alive for
    // the whole callback.
    // The guard covers the *other* half of that hazard: the whole Client may be gone
    // by the time the reply lands, since the shared DHT is torn down after us. Held
    // for the post() only — the work itself still runs on the reactor.
    dht_->find_peers(info_hash, [this, guard = dht_guard_, info_hash, on_peer](const std::vector<Address>& peers,
                                                                              const InfoHash&) {
        std::lock_guard<std::mutex> lock(guard->mutex);
        if (!guard->alive) return;  // Client stopped/destroyed — its reactor is gone
        reactor_.post([this, info_hash, peers, on_peer] {
            if (torrents_.find(info_hash) == torrents_.end()) return;  // torrent gone
            for (const Address& a : peers) on_peer(a.ip.to_string(), a.port);
        });
    });
}

void Client::announce_to_dht(const InfoHash& info_hash, std::uint16_t port,
                             std::function<void(const std::string&, std::uint16_t)> on_peer) {
    // Publish ourselves to the info-hash's DHT nodes so other clients' get_peers
    // find us (BEP 5). DhtClient is the node's shared, thread-safe instance.
    if (!dht_ || !dht_->is_running()) return;
    if (!on_peer) { dht_->announce_peer(info_hash, port); return; }
    // An announce runs a get_peers traversal of its own, so it discovers the same
    // peers a find_peers would. Deliver them through the identical guarded marshal
    // as find_peers_via_dht (see the reasoning there) instead of discarding them.
    dht_->announce_peer(info_hash, port,
                        [this, guard = dht_guard_, info_hash, on_peer](const std::vector<Address>& peers,
                                                                      const InfoHash&) {
        std::lock_guard<std::mutex> lock(guard->mutex);
        if (!guard->alive) return;  // Client stopped/destroyed — its reactor is gone
        reactor_.post([this, info_hash, peers, on_peer] {
            if (torrents_.find(info_hash) == torrents_.end()) return;  // torrent gone
            for (const Address& a : peers) on_peer(a.ip.to_string(), a.port);
        });
    });
}

Torrent* Client::add_torrent(const TorrentInfo& info, const std::string& save_path) {
    return run_on_reactor([&] { return add_torrent_impl(info, save_path); });
}

Torrent* Client::add_torrent_impl(const TorrentInfo& info, const std::string& save_path) {
    if (!info.is_valid() || !info.has_metadata()) {
        DEGITX_LOG_WARN(kLogBtClient, "rejected invalid/incomplete torrent");
        return nullptr;
    }
    const InfoHash ih = info.info_hash();
    if (closing_) return nullptr;
    if (Torrent* held = held_torrent(ih)) return held;

    const std::string path = save_path.empty() ? config_.download_path : save_path;
    auto t = std::make_unique<Torrent>(reactor_, *this, info, path);
    Torrent* raw = t.get();
    torrents_.emplace(ih, std::move(t));
    DEGITX_LOG_INFO(kLogBtClient, "added torrent {} \"{}\" → {}", short_hash(ih), info.name(),
                    path);
    return launch(*raw);
}

Torrent* Client::add_magnet(const std::string& magnet_uri, const std::string& save_path) {
    return run_on_reactor([&] { return add_magnet_impl(magnet_uri, save_path, /*resume=*/false); });
}

Torrent* Client::add_magnet_resumed(const std::string& magnet_uri, const std::string& save_path) {
    return run_on_reactor([&] { return add_magnet_impl(magnet_uri, save_path, /*resume=*/true); });
}

Torrent* Client::add_magnet_impl(const std::string& magnet_uri, const std::string& save_path, bool resume) {
    auto info = TorrentInfo::from_magnet(magnet_uri);
    if (!info || !info->is_valid()) {
        DEGITX_LOG_WARN(kLogBtClient, "rejected invalid magnet uri");
        return nullptr;
    }
    const InfoHash ih = info->info_hash();
    if (closing_) return nullptr;
    if (Torrent* held = held_torrent(ih)) return held;

    const std::string path = save_path.empty() ? config_.download_path : save_path;
    auto t = std::make_unique<Torrent>(reactor_, *this, *info, path);
    Torrent* raw = t.get();
    torrents_.emplace(ih, std::move(t));
    // Resume must be applied before start(); it completes the metadata + trusted have
    // set if a resume file exists next to the download.
    if (resume && raw->try_load_resume_data())
        DEGITX_LOG_INFO(kLogBtClient, "restored resume data for {}", short_hash(ih));
    DEGITX_LOG_INFO(kLogBtClient, "added magnet{}{} → {}", (resume ? " (resumed) " : " "),
                    short_hash(ih), path);
    return launch(*raw);
}

Torrent* Client::add_torrent_with_resume(const TorrentInfo& info, const ResumeData& resume,
                                         const std::string& save_path) {
    return run_on_reactor([&] { return add_torrent_with_resume_impl(info, resume, save_path); });
}

Torrent* Client::add_torrent_with_resume_impl(const TorrentInfo& info, const ResumeData& resume,
                                              const std::string& save_path) {
    if (!info.is_valid()) return nullptr;
    const InfoHash ih = info.info_hash();
    if (closing_) return nullptr;
    if (Torrent* held = held_torrent(ih)) return held;

    const std::string path = save_path.empty() ? config_.download_path : save_path;
    auto t = std::make_unique<Torrent>(reactor_, *this, info, path);
    Torrent* raw = t.get();
    torrents_.emplace(ih, std::move(t));
    raw->load_resume_data(resume);  // must precede start()
    return launch(*raw);
}

Torrent* Client::add_torrent_for_seeding(const TorrentInfo& info, const std::string& save_path) {
    return run_on_reactor([&]() -> Torrent* {
        if (!info.is_valid() || !info.has_metadata()) return nullptr;
        ResumeData rd;
        rd.info_hash = info.info_hash();
        rd.have      = Bitfield(info.num_pieces(), true);  // assume every piece is present
        return add_torrent_with_resume_impl(info, rd, save_path);
    });
}

void Client::save_all_resume_data() {
    run_on_reactor([&] { for (auto& [hash, t] : torrents_) t->save_resume_data(); });
}

Torrent* Client::get_torrent(const InfoHash& info_hash) {
    auto it = torrents_.find(info_hash);
    return it == torrents_.end() ? nullptr : it->second.get();
}

void Client::remove_torrent(const InfoHash& info_hash, bool /*delete_files*/) {
    run_on_reactor([&] { remove_torrent_impl(info_hash); });
}

void Client::remove_torrent_impl(const InfoHash& info_hash) {
    only_fetched_.erase(info_hash);
    drop_torrent(info_hash);
    end_fetches(info_hash, TorrentInfo{}, "the torrent was removed");
}

Torrent* Client::held_torrent(const InfoHash& info_hash) {
    Torrent* const held = get_torrent(info_hash);
    if (held == nullptr || only_fetched_.erase(info_hash) == 0) return held;
    drop_torrent(info_hash);  // its fetches wait for the one that follows
    return nullptr;
}

Torrent* Client::launch(Torrent& torrent) {
    torrent.start();
    if (torrent.has_metadata()) on_metadata(torrent);
    return &torrent;
}

void Client::drop_torrent(const InfoHash& info_hash) {
    auto it = torrents_.find(info_hash);
    if (it == torrents_.end()) return;
    DEGITX_LOG_INFO(kLogBtClient, "removed torrent {}", short_hash(info_hash));
    it->second->stop();  // closes the peers the torrent has registered in its peer list
    // stop() only closes connections the torrent knows about (its peers_ list). An
    // *outgoing* connection that has completed connect() but not yet the wire
    // handshake holds obs_ = this torrent, yet is not in peers_ until on_handshake —
    // so stop() misses it. Erasing the torrent now would leave that live connection
    // with a dangling observer, and its next message (handshake reply + payload in
    // one segment) dereferences the freed Torrent → use-after-free crashing in
    // dispatch(). Close every remaining live connection bound to this info-hash
    // while the torrent is still alive (close() fires on_closed() on it).
    for (auto& pc : connections_)
        if (!pc->closed() && pc->info_hash() == info_hash) pc->close("torrent removed");
    torrents_.erase(it);
    // Stop the DHT traversal started for this torrent: its result has no consumer
    // left, and letting it run keeps a lookup alive for a hash we no longer hold.
    if (dht_) dht_->cancel_search(info_hash);
    // File deletion is not yet implemented; the torrent's data is left on disk.
}

// ---- metadata alone ----

void Client::fetch_metadata(const InfoHash& info_hash, std::optional<Address> peer,
                            std::chrono::milliseconds timeout, MetadataCallback callback) {
    reactor_.post([=, this] { start_fetch(info_hash, peer, timeout, callback); });
}

void Client::start_fetch(const InfoHash& info_hash, std::optional<Address> peer,
                         std::chrono::milliseconds timeout, MetadataCallback callback) {
    if (!callback) return;
    if (closing_) return callback(TorrentInfo{}, false, "shutting down");
    Torrent* t = get_torrent(info_hash);
    if (t == nullptr) {
        t = add_magnet_impl("magnet:?xt=urn:btih:" + to_hex(info_hash), "", /*resume=*/false);
        if (t == nullptr) return callback(TorrentInfo{}, false, "invalid info hash");
        only_fetched_.insert(info_hash);
    }
    if (t->has_metadata()) {
        const TorrentInfo info = t->torrent_info();  // its own: the callback may remove the torrent
        return callback(info, true, "");
    }
    const std::uint64_t id = ++last_fetch_;
    const TimerId       late = reactor_.schedule(
        timeout, [this, id] { end_fetch(id, TorrentInfo{}, "metadata timeout"); });
    fetches_.emplace(id, Fetch{info_hash, std::move(callback), late});
    if (peer) t->add_peer(peer->ip.to_string(), peer->port);
}

void Client::on_metadata(Torrent& torrent) {
    const InfoHash ih = torrent.info_hash();
    if (std::none_of(fetches_.begin(), fetches_.end(),
                     [&](const auto& fetch) { return fetch.second.info_hash == ih; }))
        return;
    // Not from here: the torrent may go with its last fetch, and is what is calling.
    reactor_.post([this, info = torrent.torrent_info()] { end_fetches(info.info_hash(), info, ""); });
}

void Client::end_fetches(const InfoHash& info_hash, const TorrentInfo& info, const std::string& error) {
    std::vector<std::uint64_t> ended;
    for (const auto& [id, fetch] : fetches_)
        if (fetch.info_hash == info_hash) ended.push_back(id);
    for (const std::uint64_t id : ended) end_fetch(id, info, error);
}

void Client::end_fetch(std::uint64_t id, const TorrentInfo& info, const std::string& error) {
    const auto node = fetches_.extract(id);
    if (!node) return;
    const Fetch& fetch = node.mapped();
    reactor_.cancel(fetch.timeout);
    const bool last = std::none_of(fetches_.begin(), fetches_.end(), [&](const auto& other) {
        return other.second.info_hash == fetch.info_hash;
    });
    if (last && only_fetched_.erase(fetch.info_hash) != 0) drop_torrent(fetch.info_hash);
    fetch.callback(info, error.empty(), error);
}

TorrentStatus Client::torrent_status(const InfoHash& info_hash) {
    return run_on_reactor([&]() -> TorrentStatus {
        TorrentStatus s;
        auto it = torrents_.find(info_hash);
        if (it == torrents_.end() || !it->second) return s;
        const Torrent*     t    = it->second.get();
        const TorrentInfo& info = t->torrent_info();
        s.exists       = true;
        s.name         = info.name();
        s.has_metadata = t->has_metadata();
        s.is_complete  = t->is_complete();
        s.paused       = t->is_paused();
        s.progress     = t->progress();
        s.downloaded   = t->bytes_downloaded();
        s.uploaded     = t->bytes_uploaded();
        s.num_peers    = t->num_peers();
        if (info.has_metadata()) {
            s.total_size = std::uint64_t(info.total_size());
            for (const FileEntry& f : info.files().files())
                s.files.push_back({f.path, f.size});
        }
        return s;
    });
}

std::optional<TorrentInfo> Client::torrent_metadata(const InfoHash& info_hash) {
    return run_on_reactor([&]() -> std::optional<TorrentInfo> {
        auto it = torrents_.find(info_hash);
        if (it == torrents_.end() || !it->second) return std::nullopt;
        const Torrent* t = it->second.get();
        if (!t->has_metadata()) return std::nullopt;
        // Copy the info out under reactor ownership; TorrentInfo is a value type,
        // so the caller gets a standalone snapshot safe to use off-thread.
        return t->torrent_info();
    });
}

void Client::pause_torrent(const InfoHash& info_hash) {
    run_on_reactor([&] {
        auto it = torrents_.find(info_hash);
        if (it != torrents_.end() && it->second) it->second->pause();
    });
}

void Client::resume_torrent(const InfoHash& info_hash) {
    run_on_reactor([&] {
        auto it = torrents_.find(info_hash);
        if (it != torrents_.end() && it->second) it->second->resume();
    });
}

bool Client::save_resume_data(const InfoHash& info_hash) {
    return run_on_reactor([&]() -> bool {
        auto it = torrents_.find(info_hash);
        return it != torrents_.end() && it->second && it->second->save_resume_data();
    });
}

std::vector<Torrent*> Client::torrents() {
    std::vector<Torrent*> out;
    out.reserve(torrents_.size());
    for (auto& [hash, t] : torrents_) out.push_back(t.get());
    return out;
}

Torrent* Client::add_torrent_file(const std::string& path, const std::string& save_path) {
    auto info = TorrentInfo::from_file(path);  // pure parse — safe off the reactor thread
    if (!info) return nullptr;
    return run_on_reactor([&] { return add_torrent_impl(*info, save_path); });
}

std::size_t Client::total_peers() const {
    std::size_t n = 0;
    for (const auto& [hash, t] : torrents_) n += t->num_peers();
    return n;
}

void Client::schedule_reap() {
    if (!opened_) return;
    reap_timer_ = reactor_.schedule(std::chrono::seconds(1), [this] {
        reap_closed();
        sample_rates();
        schedule_reap();
    });
}

void Client::reap_closed() {
    connections_.erase(
        std::remove_if(connections_.begin(), connections_.end(),
                       [](const std::unique_ptr<PeerConnection>& pc) { return pc->closed(); }),
        connections_.end());
}

void Client::sample_rates() {
    std::uint64_t down = 0, up = 0;
    for (auto& [hash, t] : torrents_) {
        down += t->bytes_downloaded();
        up   += t->bytes_uploaded();
    }
    const auto now = std::chrono::steady_clock::now();
    if (last_sample_.time_since_epoch().count() != 0) {
        const double dt = std::chrono::duration<double>(now - last_sample_).count();
        if (dt > 0) {
            // Counters are monotonic, but guard against a torrent being removed
            // between samples (which would make the aggregate drop).
            const std::uint64_t d_down = down >= last_down_bytes_ ? down - last_down_bytes_ : 0;
            const std::uint64_t d_up   = up   >= last_up_bytes_   ? up   - last_up_bytes_   : 0;
            down_rate_.store(std::uint64_t(double(d_down) / dt), std::memory_order_relaxed);
            up_rate_.store(std::uint64_t(double(d_up) / dt), std::memory_order_relaxed);
        }
    }
    last_down_bytes_ = down;
    last_up_bytes_   = up;
    last_sample_     = now;
}

} // namespace librats::bittorrent
