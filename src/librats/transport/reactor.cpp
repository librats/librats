#include "librats/transport/reactor.h"

#include "librats/core/log.h"
#include "librats/transport/send_queue.h"
#include "librats/transport/stream_transport.h"
#include "librats/transport/tcp_link.h"
#include "librats/transport/udp_streams.h"

#include <degitx/async/thread_pool.hpp>
#include <degitx/core/assert.hpp>
#include <degitx/net/resolve.hpp>

#include <format>
#include <utility>

namespace librats {

namespace {

namespace async = degitx::async;

// From adopt() to established: the connect and the handshake.
constexpr std::chrono::seconds kEstablishTimeout{15};

// How often idle connections give memory back (Connection::on_maintenance_tick). One timer for all
// of them: the work is a few comparisons each.
constexpr std::chrono::seconds kSweepInterval{10};

// A listener that cannot accept (the process is out of descriptors) stays readable, and the loop
// would do nothing else: it rests this long between attempts.
constexpr std::chrono::milliseconds kAcceptRetry{100};

// Passes flush_dirty() makes. Writing a relayed circuit books the connection that carries it, so
// honest work takes two; the rest guards against a chain without an end.
constexpr int kMaxFlushPasses = 4;

async::LoopThreadOptions loop_options(uint8_t index) {
    async::LoopThreadOptions options{.name = std::format("rats-net-{}", index)};
#ifndef NDEBUG
    options.loop.on_slow_callback = [](async::Clock::Duration took) {
        DEGITX_LOG_WARN(kLogReactor,
                        "Something held a network thread for {} ms, and every connection on it "
                        "waited: handlers must not block",
                        std::chrono::duration_cast<std::chrono::milliseconds>(took).count());
    };
#endif
    return options;
}

} // namespace

struct Reactor::Dial {
    ConnId id = kInvalidConnId;
    std::string host;
    uint16_t port = 0;
    TransportKind kind = TransportKind::Tcp;
    DialProfile profile;
};

Reactor::Reactor(uint8_t index, ConnectionDelegate& delegate, SecurityProvider& security)
    : index_(index), delegate_(delegate), security_(security) {}

Reactor::~Reactor() {
    stop();
}

// ---- Lifecycle ------------------------------------------------------------------------------

Status Reactor::open() {
    if (!thread_) {
        auto thread = async::LoopThread::create(loop_options(index_));
        if (!thread) {
            return std::move(thread).error().with_context("the network event loop");
        }
        thread_ = *std::move(thread);
        loop_.store(&thread_->loop(), std::memory_order_release);
    }
    if (!thread_->started()) {
        down_ = false;
    }
    return {};
}

async::EventLoop& Reactor::loop() const {
    DEGITX_CHECK_MSG(thread_ != nullptr, "Reactor::loop() before open()");
    return thread_->loop();
}

void Reactor::listen(degitx::net::TcpListener listener) {
    listener_ = std::move(listener);
}

void Reactor::listen_udp(degitx::net::UdpSocket socket, AddressFamily family,
                         CongestionAlgorithm congestion, const UdpMuxLimits& limits) {
    mux_ =
        std::make_unique<UdpMux>(std::move(socket), family, *this, security_, limits, congestion);
    has_udp_.store(true, std::memory_order_release);
}

Status Reactor::start(async::ThreadPool* resolver) {
    if (Status opened = open(); !opened) {
        return opened;
    }
    if (thread_->started()) {
        return {};
    }
    resolver_ = resolver;

    if (listener_.is_open()) {
        Status watched =
            listener_.watch(async::Interest::read, [this](IoEvents) { accept_pending(); });
        if (!watched) {
            return std::move(watched).error().with_context("the TCP listener");
        }
    }
    if (mux_) {
        if (Status watched = mux_->watch(); !watched) {
            return std::move(watched).error().with_context("the UDP socket");
        }
    }
    sweep_timer_ = loop().add_timer(kSweepInterval, [this] { sweep(); });
    if (path_sample_interval_.count() > 0) {
        sample_timer_ = loop().add_timer(path_sample_interval_, [this] { sample_all_paths(); });
    }
    if (Status started = thread_->start(); !started) {
        return std::move(started).error().with_context("the network thread");
    }
    DEGITX_LOG_INFO(kLogReactor, "Reactor {} started (backend: {})", index_, loop().backend_name());
    return {};
}

void Reactor::stop() {
    if (down_) {
        return;
    }
    if (thread_->started()) {
        // Behind everything posted so far: sends still go out, closes still settle.
        post([this] { shut_down(); });
        if (const Status ended = thread_->stop(); !ended) {
            DEGITX_LOG_ERROR(kLogReactor, "Reactor {} ended early: {}", index_,
                             ended.error().message());
        }
    }
    if (!down_) {
        shut_down(); // never started, or its loop failed
    }
    DEGITX_LOG_INFO(kLogReactor, "Reactor {} stopped", index_);
}

void Reactor::shut_down() {
    flush_dirty();
    process_pending_close();
    down_ = true;

    listener_.close();
    for (const auto& [id, conn] : conns_) {
        conn->shutdown_link(CloseReason::ReactorShutdown);
        delegate_.on_closed(*conn, CloseReason::ReactorShutdown);
    }
    conns_.clear();
    conn_count_.store(0, std::memory_order_relaxed);
    if (mux_) {
        has_udp_.store(false, std::memory_order_release);
        mux_->shutdown();
        mux_.reset();
    }

    dirty_.clear();
    pending_close_.clear();
    resolving_.clear();
    cancelled_dials_.clear();
    delayed_.clear();
    sweep_timer_.release();
    sample_timer_.release();

    // What the connections pooled on this thread. Explicitly: a pool left to the thread's exit is a
    // heap corruption on MinGW (send_queue.cpp, udp_streams.cpp).
    SendQueue::release_pooled_chunks();
    udp::SendStream::release_pooled_chunks();
}

bool Reactor::on_reactor_thread() const noexcept {
    const async::EventLoop* const loop = loop_.load(std::memory_order_acquire);
    return loop != nullptr && async::EventLoop::current() == loop;
}

// ---- Dialing --------------------------------------------------------------------------------

ConnId Reactor::connect(std::string host, uint16_t port, TransportKind kind, DialProfile profile) {
    if (kind == TransportKind::Udp && !has_udp()) {
        DEGITX_LOG_DEBUG(kLogReactor, "Reactor {} has no UDP socket to dial {}:{} from", index_,
                         host, port);
        return kInvalidConnId;
    }
    const ConnId id = reserve_conn_id();
    auto dial = std::make_unique<Dial>(
        Dial{.id = id, .host = std::move(host), .port = port, .kind = kind, .profile = profile});
    post([this, dial = std::move(dial)]() mutable { start_dial(std::move(dial)); });
    return id;
}

void Reactor::start_dial(std::unique_ptr<Dial> dial) {
    if (resolve_dial(dial->id) || down_) {
        return;
    }
    const auto ip = IpAddress::parse(dial->host);
    if (!ip) {
        resolve(std::move(dial));
    } else if (dial->kind == TransportKind::Udp) {
        dial_udp(*dial, {*ip});
    } else {
        dial_tcp(*dial, {*ip});
    }
}

void Reactor::resolve(std::unique_ptr<Dial> dial) {
    if (resolver_ == nullptr) {
        DEGITX_LOG_DEBUG(kLogReactor, "Nothing here resolves names; cannot dial {}", dial->host);
        abort_dial(*dial);
        return;
    }
    auto wanted = std::make_shared<std::monostate>();
    const std::weak_ptr<std::monostate> mark = wanted;
    resolving_.emplace(dial->id, std::move(wanted));
    resolver_->submit([this, mark, dial = std::move(dial)]() mutable {
        if (mark.expired()) {
            return; // called off while it waited for a thread
        }
        auto addresses = degitx::net::resolve_blocking(dial->host);
        post([this, dial = std::move(dial), addresses = std::move(addresses)] {
            if (resolving_.erase(dial->id) == 0) {
                return; // called off meanwhile
            }
            if (!addresses) {
                DEGITX_LOG_DEBUG(kLogReactor, "Cannot dial {}: {}", dial->host,
                                 addresses.error().message());
                abort_dial(*dial);
            } else if (dial->kind == TransportKind::Udp) {
                dial_udp(*dial, *addresses);
            } else {
                dial_tcp(*dial, *addresses);
            }
        });
    });
}

void Reactor::dial_udp(const Dial& dial, const std::vector<IpAddress>& addresses) {
    // The one socket cannot leave its address family, and refusals at this layer are silent: a dial
    // sent out all the same would look like a peer slow to answer until it gave up. Known now, it
    // costs nothing, and the dialer brings the other transport in at once.
    for (const IpAddress& ip : addresses) {
        if (!mux_ || !family_can_reach(mux_->family(), ip.is_v6())) {
            continue;
        }
        auto transport = mux_->connect(Address{.ip = ip, .port = dial.port}, dial.profile);
        if (!transport) {
            break;
        }
        if (Connection* conn = adopt(std::move(transport), ConnRole::Outbound, dial.id)) {
            conn->set_dial_address(dial.host, dial.port);
        }
        return;
    }
    DEGITX_LOG_DEBUG(kLogReactor, "The UDP socket cannot reach {}:{}", dial.host, dial.port);
    abort_dial(dial);
}

void Reactor::dial_tcp(const Dial& dial, const std::vector<IpAddress>& addresses) {
    // The first one a connect can be started to. One that starts and then fails ends the dial:
    // trying several at once is the dialer's business.
    for (const IpAddress& ip : addresses) {
        auto socket =
            degitx::net::TcpSocket::start_connect(loop(), Address{.ip = ip, .port = dial.port});
        if (!socket) {
            DEGITX_LOG_DEBUG(kLogReactor, "{}", socket.error().message());
            continue;
        }
        auto link = std::make_unique<TcpLink>(*std::move(socket), *this);
        if (const Status watched = link->watch(ConnRole::Outbound); !watched) {
            DEGITX_LOG_WARN(kLogReactor, "{}", watched.error().message());
            break;
        }
        if (Connection* conn = adopt(over_stream(std::move(link), ConnRole::Outbound),
                                     ConnRole::Outbound, dial.id)) {
            conn->set_dial_address(dial.host, dial.port);
        }
        return;
    }
    abort_dial(dial);
}

void Reactor::abort_dial(const Dial& dial) {
    delegate_.on_dial_aborted(index_, dial.id, dial.host, dial.port);
}

bool Reactor::resolve_dial(ConnId id) {
    resolved_watermark_ = (std::max)(resolved_watermark_, id);
    return cancelled_dials_.erase(id) > 0;
}

void Reactor::close(ConnId id, CloseReason reason) {
    close_conn(id, reason, /*spare_established=*/false);
}

void Reactor::cancel_dial(ConnId id, CloseReason reason) {
    close_conn(id, reason, /*spare_established=*/true);
}

void Reactor::close_conn(ConnId id, CloseReason reason, bool spare_established) {
    execute([this, id, reason, spare_established] {
        if (const Connection* conn = find(id)) {
            if (!spare_established || conn->state() != ConnState::Established) {
                mark_for_close(id, reason);
            }
        } else if (resolving_.erase(id) == 0 && id > resolved_watermark_) {
            // Its dial is still queued behind this task: leave word for it.
            cancelled_dials_.insert(id);
        }
    });
}

// ---- Accepting ------------------------------------------------------------------------------

void Reactor::accept_pending() {
    while (true) {
        auto accepted = listener_.try_accept();
        if (!accepted) {
            DEGITX_LOG_WARN(kLogReactor, "{}; trying again in {} ms", accepted.error().message(),
                            kAcceptRetry.count());
            if (listener_.set_interest(async::Interest::none)) {
                schedule(kAcceptRetry, [this] {
                    if (const Status on = listener_.set_interest(async::Interest::read); !on) {
                        DEGITX_LOG_ERROR(kLogReactor, "No longer accepting: {}",
                                         on.error().message());
                    }
                });
            }
            return;
        }
        std::optional<degitx::net::TcpSocket>& socket = *accepted;
        if (!socket) {
            return; // no more for now
        }
        // At the peer limit a newcomer is turned away before it costs a handshake, and the queue is
        // emptied all the same. The exact limit is applied once the peer is known.
        if (!admit_inbound()) {
            continue;
        }
        auto link = std::make_unique<TcpLink>(*std::move(socket), *this);
        if (const Status watched = link->watch(ConnRole::Inbound); !watched) {
            DEGITX_LOG_WARN(kLogReactor, "{}", watched.error().message());
            continue;
        }
        if (Connection* conn = adopt(over_stream(std::move(link), ConnRole::Inbound),
                                     ConnRole::Inbound, reserve_conn_id())) {
            conn->start_handshake(); // connected already
        }
    }
}

bool Reactor::admit_inbound() {
    return delegate_.admit_inbound();
}

ConnId Reactor::adopt_inbound(std::unique_ptr<Transport> transport) {
    // The mux asked before it answered the dial; the answer may have changed since.
    if (!admit_inbound()) {
        return kInvalidConnId;
    }
    const ConnId id = reserve_conn_id();
    Connection* const conn = adopt(std::move(transport), ConnRole::Inbound, id);
    if (conn == nullptr) {
        return kInvalidConnId;
    }
    conn->start_handshake(); // it came with its dialer's first message
    return id;
}

bool Reactor::adopt_relayed(ConnId id, std::unique_ptr<Transport> transport) {
    // Admitted when the circuit was accepted (CircuitService::expect_relayed).
    Connection* const conn = adopt(std::move(transport), ConnRole::Inbound, id);
    if (conn == nullptr) {
        return false; // closed while it was on its way
    }
    conn->start_handshake();
    return true;
}

void Reactor::adopt_link(ConnId id, std::unique_ptr<Link> link, ConnRole role, bool connected) {
    execute([this, id, link = std::move(link), role, connected]() mutable {
        Connection* const conn = adopt(over_stream(std::move(link), role), role, id);
        if (conn != nullptr && connected) {
            conn->start_handshake();
        }
    });
}

std::unique_ptr<Transport> Reactor::over_stream(std::unique_ptr<Link> link, ConnRole role) {
    return std::make_unique<StreamTransport>(std::move(link), role, security_);
}

Connection* Reactor::adopt(std::unique_ptr<Transport> transport, ConnRole role, ConnId id) {
    if (resolve_dial(id) || down_) {
        return nullptr; // called off; dropping the transport ends the attempt
    }
    auto conn = std::make_unique<Connection>(id, std::move(transport), role, *this, delegate_);
    conn->set_establish_timer(loop().add_timer(kEstablishTimeout, [this, id] {
        if (const Connection* late = find(id)) {
            mark_for_close(id, late->state() == ConnState::Connecting
                                   ? CloseReason::ConnectFailed
                                   : CloseReason::HandshakeFailed);
        }
    }));
    conn_count_.fetch_add(1, std::memory_order_relaxed);
    return conns_.emplace(id, std::move(conn)).first->second.get();
}

// ---- Relayed datagram connections -----------------------------------------------------------

std::optional<Address> Reactor::datagram_peer(ConnId id) {
    const Connection* const conn = find(id);
    if (!mux_ || conn == nullptr || conn->transport() != TransportKind::Udp) {
        return std::nullopt;
    }
    return conn->remote_endpoint();
}

void Reactor::connect_relayed(ConnId id, ConnId carrier, udp::Cid cid, ForwardedCircuit circuit) {
    execute([this, id, carrier, cid, circuit = std::move(circuit)]() mutable {
        const auto relay = datagram_peer(carrier);
        auto transport = relay ? mux_->connect_relayed(*relay, cid, std::move(circuit)) : nullptr;
        if (!transport) {
            resolve_dial(id);
            return;
        }
        adopt(std::move(transport), ConnRole::Outbound, id);
    });
}

void Reactor::expect_relayed(ConnId id, ConnId carrier, udp::Cid cid, ForwardedCircuit circuit) {
    execute([this, id, carrier, cid, circuit = std::move(circuit)]() mutable {
        const auto relay = datagram_peer(carrier);
        if (!relay || !mux_->expect_relayed(cid, *relay, id, std::move(circuit))) {
            resolve_dial(id);
        }
    });
}

void Reactor::forward_datagrams(ConnId dialer, ConnId responder, udp::Cid cid,
                                std::shared_ptr<std::atomic<uint64_t>> bytes, uint64_t rate,
                                uint64_t burst) {
    execute([this, dialer, responder, cid, bytes = std::move(bytes), rate, burst]() mutable {
        if (!datagram_peer(dialer) || !datagram_peer(responder)) {
            return;
        }
        const auto from = mux_->end_of(dialer);
        const auto to = mux_->end_of(responder);
        if (from && to) {
            mux_->forward(cid, *from, *to, std::move(bytes), rate, burst);
        }
    });
}

void Reactor::stop_forwarding(udp::Cid cid) {
    execute([this, cid] {
        if (mux_) {
            mux_->unforward(cid);
        }
    });
}

// ---- The shared datagram socket -------------------------------------------------------------

void Reactor::nudge_datagram_peers() {
    execute([this] {
        if (mux_) {
            mux_->nudge();
        }
    });
}

void Reactor::on_foreign_datagram(UdpMux::ForeignHandler handler) {
    if (mux_) {
        mux_->on_foreign(std::move(handler));
    }
}

void Reactor::send_foreign_datagram(const Address& to, Bytes datagram) {
    execute([this, to, datagram = std::move(datagram)] {
        if (mux_) {
            mux_->send_foreign(to, datagram);
        }
    });
}

// ---- Connections ----------------------------------------------------------------------------

Connection* Reactor::find(ConnId id) noexcept {
    const auto it = conns_.find(id);
    return it == conns_.end() ? nullptr : it->second.get();
}

void Reactor::broadcast(FrameHeader header, std::shared_ptr<const Bytes> payload,
                        std::vector<ConnId> to, Deadline deadline, uint64_t tag, uint8_t rank) {
    execute([this, header, payload = std::move(payload), to = std::move(to), deadline, tag, rank] {
        for (const ConnId id : to) {
            Connection* const conn = find(id);
            if (conn != nullptr && conn->state() == ConnState::Established) {
                conn->send(header, ByteView(*payload), deadline, tag, rank);
            }
        }
    });
}

void Reactor::wake(ConnId id, IoEvents events) {
    if (!events.empty()) {
        execute([this, id, events] { dispatch_link_events(id, events); });
    }
}

void Reactor::dispatch_link_events(ConnId id, IoEvents events) {
    Connection* const conn = find(id);
    if (conn == nullptr || conn->state() == ConnState::Closing ||
        conn->state() == ConnState::Closed) {
        return;
    }
    // Condemned in this turn and torn down at its end. Events reported beside the one that closed
    // it would still change its state, against the decision taken on the state it had:
    // cancel_dial() spares what has established, and an attempt finishing its handshake just after
    // that check would reach the peer table, take the place of the sibling that beat it, and then
    // go itself. Both links would be gone, and with them the peer.
    if (!pending_close_.empty() && pending_close_.contains(id)) {
        return;
    }

    // Reading comes first: a hang-up or an error may be reported with the peer's last bytes still
    // waiting, which the application is owed, and the read is also what tells a clean end from a
    // broken one. on_error() is for what it did not settle.
    bool keep = true;
    if (events.readable()) {
        keep = conn->on_readable();
    }
    if (keep && (events.error() || events.hangup())) {
        keep = conn->on_error();
    }
    if (keep && events.writable()) {
        keep = conn->on_writable();
    }
    if (!keep) {
        mark_for_close(id, conn->close_reason());
    }
}

void Reactor::schedule(std::chrono::milliseconds delay, Task task) {
    if (down_) {
        return;
    }
    const auto it = delayed_.emplace(delayed_.end());
    it->task = std::move(task);
    it->timer = loop().add_timer(delay, [this, it] {
        const Task run = std::move(it->task);
        delayed_.erase(it);
        run();
    });
}

void Reactor::sweep() {
    for (const auto& [id, conn] : conns_) {
        conn->on_maintenance_tick();
    }
    sweep_timer_.reset(kSweepInterval);
}

void Reactor::sample_all_paths() {
    sample_timer_.reset(path_sample_interval_);
    // By id and not over the map: the delegate hands each sample to the application, which may do
    // anything with the connections.
    std::vector<ConnId> ids;
    ids.reserve(conns_.size());
    for (const auto& [id, conn] : conns_) {
        ids.push_back(id);
    }
    for (const ConnId id : ids) {
        Connection* const conn = find(id);
        if (conn == nullptr || conn->state() != ConnState::Established) {
            continue;
        }
        const PathStats stats = conn->sample_path();
        if (stats.valid) {
            delegate_.on_path_sample(*conn, stats);
        }
    }
}

// ---- The end of a turn ----------------------------------------------------------------------

void Reactor::book_turn() {
    if (!turn_booked_) {
        turn_booked_ = true;
        loop().defer([this] { end_turn(); });
    }
}

void Reactor::end_turn() {
    flush_dirty();
    process_pending_close();
    if (mux_) {
        mux_->flush_output();
    }
    turn_booked_ = false;
    if (!dirty_.empty() || !pending_close_.empty()) {
        book_turn(); // closing one connection wrote to another
    }
}

void Reactor::mark_dirty(ConnId id) {
    dirty_.push_back(id);
    book_turn();
}

void Reactor::flush_dirty() {
    for (int pass = 0; pass < kMaxFlushPasses && !dirty_.empty(); ++pass) {
        writing_.clear();
        writing_.swap(dirty_);
        for (const ConnId id : writing_) {
            Connection* const conn = find(id);
            if (conn == nullptr || conn->state() != ConnState::Established) {
                continue;
            }
            if (!conn->flush_pending()) {
                mark_for_close(id, conn->close_reason());
            }
        }
    }
}

void Reactor::mark_for_close(ConnId id, CloseReason reason) {
    pending_close_.emplace(id, reason); // the first reason stands
    book_turn();
}

void Reactor::process_pending_close() {
    if (pending_close_.empty()) {
        return;
    }
    const auto batch = std::exchange(pending_close_, {});
    for (const auto& [id, reason] : batch) {
        remove(id, reason);
    }
}

void Reactor::remove(ConnId id, CloseReason reason) {
    const auto it = conns_.find(id);
    if (it == conns_.end()) {
        return;
    }
    // Out of the table before anyone is told. Going out of scope closes the socket, or hands a
    // datagram connection back to the mux, which lets it say what it still owes.
    const std::unique_ptr<Connection> conn = std::move(it->second);
    conns_.erase(it);
    conn->cancel_establish_timer();
    conn_count_.fetch_sub(1, std::memory_order_relaxed);

    DEGITX_LOG_DEBUG(kLogReactor, "Connection {} closed ({})", id, to_string(reason));
    conn->shutdown_link(reason);
    delegate_.on_closed(*conn, reason);
}

} // namespace librats
