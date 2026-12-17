#include "librats/transport/reactor.h"
#include "librats/transport/send_queue.h"
#include "librats/transport/stream_transport.h"
#include "librats/transport/tcp_link.h"
#include "librats/transport/udp_streams.h"
#include "librats/core/ip_address.h"
#include "librats/core/log.h"
#include "librats/util/network_utils.h"

#include <cstring>
#include <utility>

namespace librats {

namespace {

/// Turn a dial target into the numeric endpoint the datagram transport needs.
/// A literal is used as-is; a hostname is resolved in the order this socket can
/// actually use.
///
/// The order matters as much as the result. One mux socket serves every peer and
/// is bound in one family, which the default configuration makes IPv4 — so asking
/// for AAAA first, as TCP can afford to, would keep handing back addresses this
/// socket cannot send to while the same host advertises a perfectly dialable A
/// record. Answering with a reachable address is the whole job here.
std::optional<Address> resolve_dial_target(const std::string& host, int port,
                                           AddressFamily af) {
    if (auto ip = IpAddress::parse(host))
        return Address{*ip, static_cast<uint16_t>(port)};

    if (af != AddressFamily::IPv4) {
        if (auto ip = IpAddress::parse(network_utils::resolve_hostname_v6(host)))
            return Address{*ip, static_cast<uint16_t>(port)};
    }
    if (af != AddressFamily::IPv6) {
        if (auto ip = IpAddress::parse(network_utils::resolve_hostname(host)))
            return Address{*ip, static_cast<uint16_t>(port)};
    }
    return std::nullopt;
}

} // namespace

Reactor::Reactor(uint8_t index, ConnectionDelegate& delegate, SecurityProvider& security)
    : index_(index), delegate_(delegate), security_(security), poller_(IOPoller::create()) {}

Reactor::~Reactor() {
    stop();
}

// ── Lifecycle ───────────────────────────────────────────────────────────────

void Reactor::listen(socket_t server_socket) {
    server_socket_ = server_socket;
}

void Reactor::listen_udp(socket_t udp_socket, AddressFamily family,
                         CongestionAlgorithm congestion, UdpMuxLimits limits) {
    mux_ = std::make_unique<UdpMux>(udp_socket, family, *this, security_, limits, congestion);
}

void Reactor::start() {
    if (running_.exchange(true)) return;
    thread_ = std::thread(&Reactor::run, this);
}

void Reactor::stop() {
    if (!running_.exchange(false)) {
        if (thread_.joinable()) thread_.join();
        return;
    }
    wakeup_.signal();              // break the poll wait
    if (thread_.joinable()) thread_.join();
}

// ── Work submission ─────────────────────────────────────────────────────────

bool Reactor::on_reactor_thread() const noexcept {
    return std::this_thread::get_id() == thread_id_.load(std::memory_order_acquire);
}

void Reactor::post(Task task) {
    // After stop() the loop has exited and (apart from the brief stopping window
    // caught by the final drain in run()) the task will never run. Enqueue anyway
    // so its captures are released at destruction, but flag the dropped work.
    if (!running_.load(std::memory_order_acquire))
        DEGITX_LOG_DEBUG(kLogReactor, "Reactor {} post() after stop; task may not run",
                         static_cast<int>(index_));
    tasks_.push(std::move(task));
    wakeup_.signal();
}

void Reactor::execute(Task task) {
    if (on_reactor_thread()) task();
    else                     post(std::move(task));
}

ConnId Reactor::connect(std::string host, int port, TransportKind kind, DialProfile profile) {
    if (kind == TransportKind::Udp && !mux_) {
        DEGITX_LOG_DEBUG(kLogReactor, "Reactor {} has no datagram transport; refusing UDP dial to "
                         "{}:{}", static_cast<int>(index_), host, port);
        return kInvalidConnId;
    }

    // Reserve the id here, on the calling thread, rather than inside the task. The
    // caller can then cancel this exact attempt (close()) before the task has even
    // run — which is what makes racing one transport against the other cancellable
    // instead of a matter of luck.
    const ConnId id = next_conn_id_.fetch_add(1, std::memory_order_relaxed);
    post([this, host = std::move(host), port, kind, profile, id] {
        start_dial(id, host, port, kind, profile);
    });
    return id;
}

void Reactor::start_dial(ConnId id, const std::string& host, int port, TransportKind kind,
                         DialProfile profile) {
    if (kind == TransportKind::Udp) {
        const auto target = resolve_dial_target(host, port, mux_->family());
        if (!target) {
            DEGITX_LOG_DEBUG(kLogReactor, "Cannot resolve {} for a UDP dial", host);
            abort_dial(id, host, port);
            return;
        }
        // The one mux socket cannot leave its own address family, and that is
        // knowable here rather than after the fact. Saying so now costs nothing —
        // the dialer brings the other transport in at once. Dialing anyway would
        // spend the Initial's whole give-up on datagrams the kernel refuses one by
        // one, and refusals at that layer are per-packet and silent: a dial that
        // never had a chance would be indistinguishable from a peer that is merely
        // slow to answer.
        if (!family_can_reach(mux_->family(), target->ip.is_v6())) {
            DEGITX_LOG_DEBUG(kLogReactor, "Datagram socket cannot reach {}; leaving {}:{} to the "
                             "other transport", target->to_string(), host, port);
            abort_dial(id, host, port);
            return;
        }
        std::unique_ptr<Transport> transport = mux_->connect(*target, profile);
        if (!transport) { abort_dial(id, host, port); return; }

        Connection* conn = adopt(std::move(transport), ConnRole::Outbound, id);
        if (conn) conn->set_dial_address(host, static_cast<uint16_t>(port));
        return;
    }

    socket_t sock = tcp_connect_start(host, port);
    if (!is_valid_socket(sock)) {
        DEGITX_LOG_DEBUG(kLogReactor, "Outbound connect to {}:{} failed to start", host, port);
        abort_dial(id, host, port);
        return;
    }
    Connection* conn = adopt(over_stream(std::make_unique<TcpLink>(sock, *this), ConnRole::Outbound),
                             ConnRole::Outbound, id);
    if (!conn) { close_socket(sock); return; }   // the dial was cancelled while queued
    conn->set_dial_address(host, static_cast<uint16_t>(port));
}

void Reactor::adopt_link(ConnId id, std::unique_ptr<Link> link, ConnRole role, bool connected) {
    // A unique_ptr cannot be captured by a std::function, which is what the task
    // queue holds — so the link travels in a shared holder it is moved out of on
    // arrival. If the task is never run (a reactor stopped under us), the holder
    // dies with it and takes the link with it, which is the right outcome.
    auto holder = std::make_shared<std::unique_ptr<Link>>(std::move(link));
    execute([this, id, holder, role, connected] {
        Connection* conn = adopt(over_stream(std::move(*holder), role), role, id);
        if (!conn) return;
        // Already-connected links skip the Connecting state entirely, exactly as an
        // accepted socket does; the rest wait for the PollOut that wake() will bring
        // once the far end answers.
        if (connected) conn->start_handshake();
    });
}

// ── Relayed datagram connections ────────────────────────────────────────────

std::optional<Address> Reactor::datagram_peer(ConnId id) {
    Connection* conn = find(id);
    if (!mux_ || !conn || conn->transport() != TransportKind::Udp) return std::nullopt;
    return conn->remote_endpoint();
}

void Reactor::connect_relayed(ConnId id, ConnId carrier, udp::Cid cid, ForwardedCircuit circuit) {
    // Carried in a shared holder for the same reason adopt_link's link is; a task
    // that never runs drops it, and that ends the circuit.
    auto holder = std::make_shared<ForwardedCircuit>(std::move(circuit));
    execute([this, id, carrier, cid, holder] {
        const auto relay = datagram_peer(carrier);
        auto transport = relay ? mux_->connect_relayed(*relay, cid, std::move(*holder)) : nullptr;
        if (!transport) {
            resolve_dial(id);
            return;
        }
        adopt(std::move(transport), ConnRole::Outbound, id);
    });
}

void Reactor::expect_relayed(ConnId id, ConnId carrier, udp::Cid cid, ForwardedCircuit circuit) {
    auto holder = std::make_shared<ForwardedCircuit>(std::move(circuit));
    execute([this, id, carrier, cid, holder] {
        const auto relay = datagram_peer(carrier);
        if (!relay || !mux_->expect_relayed(cid, *relay, id, std::move(*holder))) resolve_dial(id);
    });
}

void Reactor::forward_datagrams(ConnId dialer, ConnId responder, udp::Cid cid,
                                std::shared_ptr<std::atomic<uint64_t>> bytes, uint64_t rate,
                                uint64_t burst) {
    execute([this, dialer, responder, cid, bytes = std::move(bytes), rate, burst]() mutable {
        if (!datagram_peer(dialer) || !datagram_peer(responder)) return;
        const auto from = mux_->end_of(dialer);
        const auto to   = mux_->end_of(responder);
        if (from && to) mux_->forward(cid, *from, *to, std::move(bytes), rate, burst);
    });
}

void Reactor::nudge_datagram_peers() {
    execute([this] {
        if (mux_) mux_->nudge();
    });
}

void Reactor::on_foreign_datagram(UdpMux::ForeignHandler handler) {
    if (mux_) mux_->on_foreign(std::move(handler));
}

void Reactor::send_foreign_datagram(const Address& to, Bytes datagram) {
    execute([this, to, datagram = std::move(datagram)] {
        if (mux_) mux_->send_foreign(to, datagram);
    });
}

void Reactor::stop_forwarding(udp::Cid cid) {
    execute([this, cid] {
        if (mux_) mux_->unforward(cid);
    });
}

void Reactor::wake(ConnId id, uint32_t events) {
    if (events == 0) return;
    execute([this, id, events] { dispatch_events(id, events); });
}

void Reactor::abort_dial(ConnId id, const std::string& host, int port) {
    resolve_dial(id);  // the id is spent either way; release any cancellation slot
    delegate_.on_dial_aborted(index_, id, host, static_cast<uint16_t>(port));
}

void Reactor::close(ConnId id, CloseReason reason) {
    close_conn(id, reason, /*spare_established=*/false);
}

void Reactor::cancel_dial(ConnId id, CloseReason reason) {
    close_conn(id, reason, /*spare_established=*/true);
}

void Reactor::close_conn(ConnId id, CloseReason reason, bool spare_established) {
    execute([this, id, reason, spare_established] {
        auto it = conns_.find(id);
        if (it != conns_.end()) {
            // It got there first: the dial it was is over, and what it left behind
            // is a connection to a peer. Whether that one or another link survives
            // is decided by the peer table on both ends alike — see peer_table.cpp.
            if (spare_established && it->second->state() == ConnState::Established) return;
            mark_for_close(id, reason);
            return;
        }
        // Not adopted yet: its connect task is still queued behind this one. Leave
        // a note so adopt() drops it on arrival. Ids at or below the watermark have
        // already come and gone, so they need no slot (and cannot leak one).
        if (id != kInvalidConnId && id > resolved_watermark_) cancelled_dials_.insert(id);
    });
}

void Reactor::broadcast(FrameHeader header, std::shared_ptr<const Bytes> payload,
                        std::vector<ConnId> to, Deadline deadline, uint64_t tag, uint8_t rank) {
    execute([this, header, payload = std::move(payload), to = std::move(to), deadline, tag, rank] {
        for (const ConnId id : to) {
            Connection* conn = find(id);   // gone meanwhile: nothing to send it on
            if (conn && conn->state() == ConnState::Established)
                conn->send(header, ByteView(*payload), deadline, tag, rank);
        }
    });
}

// ── Timers ──────────────────────────────────────────────────────────────────

TimerId Reactor::schedule(std::chrono::milliseconds delay, Task on_fire) {
    return timers_.schedule(delay, std::move(on_fire));
}

void Reactor::cancel(TimerId id) {
    timers_.cancel(id);
}

// ── Lookups / interest ──────────────────────────────────────────────────────

Connection* Reactor::find(ConnId id) noexcept {
    auto it = conns_.find(id);
    return it == conns_.end() ? nullptr : it->second.get();
}

void Reactor::set_interest(socket_t sock, uint32_t events) {
    poller_->modify(sock, events);
}

// ── Reactor loop ────────────────────────────────────────────────────────────

void Reactor::run() {
    thread_id_ = std::this_thread::get_id();
    DEGITX_LOG_INFO(kLogReactor, "Reactor {} started (backend: {})", static_cast<int>(index_),
                    poller_->name());

    set_socket_nonblocking(wakeup_.fd());
    poller_->add(wakeup_.fd(), PollIn);
    if (is_valid_socket(server_socket_)) {
        set_socket_nonblocking(server_socket_);
        poller_->add(server_socket_, PollIn);
    }
    if (mux_) {
        set_socket_nonblocking(mux_->socket());
        poller_->add(mux_->socket(), PollIn);
    }

    PollResult        events[kMaxEvents];
    std::vector<Task> task_batch;

    schedule_maintenance();
    if (path_sample_interval_.count() > 0) schedule_path_sample();

    while (running_.load(std::memory_order_relaxed)) {
        int timeout = timers_.next_timeout_ms(kMaxPollMs);
        // The datagram transport keeps its own deadlines — loss timers, delayed
        // acks, keep-alives — rather than being swept on a fixed cadence, so the
        // wait has to cover the earliest of them too. With nothing due it
        // contributes nothing, and an idle mux costs no wake-ups at all.
        if (mux_) timeout = mux_->next_timeout_ms(timeout);
        const int n = poller_->wait(events, kMaxEvents, timeout);

        // Empty the wakeup pipe BEFORE taking the task snapshot, never after.
        //
        // post() pushes a task and then writes a byte, and those two arrive here as
        // two separate facts. Draining last would let a byte written *while this
        // turn was running its tasks* be thrown away along with the ones that
        // brought us here — and the task it belonged to was pushed after the
        // snapshot, so it does not run either. It would then sit in the queue with
        // nothing left to announce it, until the next poll timeout woke the loop
        // for some other reason: up to kMaxPollMs of latency, at random.
        //
        // Draining first inverts that. A byte written any time after this line is
        // still in the pipe when the loop comes back round, so wait() returns at
        // once — whether or not its task made this turn's snapshot. The cost is one
        // recv per turn, which is nothing against the work a turn does.
        drain_wakeup();
        drain_tasks(task_batch);                         // connect/close/send-arm
        for (int i = 0; i < n; ++i) handle_event(events[i]);
        timers_.run_due();
        // Service whatever datagram deadlines have come due. Deliberately not a
        // TimerQueue entry: those deadlines move on nearly every packet, and
        // re-scheduling a timer that often would cost far more than the one
        // comparison this is when nothing is due. Before process_pending_close(),
        // so a connection that dies here is torn down in the same turn.
        if (mux_) mux_->tick();
        // Everything queued by send() during this turn goes to the wire here, in
        // one write per connection rather than one per frame. Deliberately after
        // the mux tick — a handler it dispatched may well have sent something —
        // and before the close pass, so a connection that dies on the write is
        // torn down in the same turn.
        flush_dirty();
        process_pending_close();
        // The mux batches its datagrams; the ones it collected inside a readable
        // event or a tick have already gone out, but an application send reaches a
        // UDP connection from a task, outside any batch of its own. Flushing once here
        // covers those without giving any of them a timer to wait on (and the mux
        // never lets such a batch grow past one pacer release before it goes).
        if (mux_) mux_->flush_output();
    }

    // Graceful drain: run whatever was queued before/around stop() so in-flight
    // sends flush and explicit closes settle, then tear everything down. (post()
    // may still race in after this; such tasks are dropped — see post().)
    drain_tasks(task_batch);
    flush_dirty();               // in-flight sends leave before the door closes
    process_pending_close();
    shutdown_connections();
    if (mux_) mux_->shutdown();   // after the connections, so no transport outlives it

    // Timers outlive the loop that scheduled them unless the heap goes with it,
    // and schedule_maintenance() re-arms itself: an entry left behind would start
    // a second self-perpetuating chain on the next run(), so N restarts would cost
    // N+1 sweeps per interval and N+1 timed wake-ups, for as long as the node
    // lives. Whatever else is still pending — establish deadlines, backoffs —
    // belongs to connections that no longer exist.
    timers_.clear();

    // Hand back the sockets this loop registered above. A registration belongs to a
    // descriptor, and a stopped reactor can be started again on freshly opened ones
    // — which the kernel is free to hand the very same descriptor numbers, and on
    // the BSDs, which allocate the lowest free one, very nearly always does. The
    // backends that keep a registration table of their own (kqueue, poll, IOCP)
    // would then refuse to add a descriptor they believe is already watched, while
    // the kernel forgot it the moment it was closed — leaving a restarted node
    // polling nothing at all: no accepts, no datagrams, every dial to it timing out.
    // epoll drops a closed descriptor by itself, which is why this only ever showed
    // on macOS.
    //
    // The listen sockets themselves are the node's to close, and it does so after
    // joining this thread — so they are still open here, which is exactly when a
    // registration can still be withdrawn cleanly.
    poller_->remove(wakeup_.fd());
    if (is_valid_socket(server_socket_)) {
        poller_->remove(server_socket_);
        // Forgotten as well as unwatched: the next run() must not re-add a
        // descriptor the node closed in between, which by then may name something
        // else entirely. listen() hands over the new one before every start.
        server_socket_ = RATS_INVALID_SOCKET;
    }
    if (mux_) {
        poller_->remove(mux_->socket());
        mux_.reset();
    }

    // Every connection and stream this thread ran is gone now, so the buffers they
    // pooled per thread can go too — explicitly, since a pool left for thread exit
    // to free is a heap corruption on MinGW (send_queue.cpp, udp_streams.cpp).
    SendQueue::release_pooled_chunks();
    udp::SendStream::release_pooled_chunks();

    DEGITX_LOG_INFO(kLogReactor, "Reactor {} stopped", static_cast<int>(index_));
}

void Reactor::drain_tasks(std::vector<Task>& scratch) {
    tasks_.drain(scratch);
    for (auto& task : scratch) task();
}

void Reactor::drain_wakeup() {
    wakeup_.drain();
}

void Reactor::handle_event(const PollResult& ev) {
    const socket_t fd = ev.fd;

    // Already emptied at the top of the turn — see run(). Nothing to do but
    // recognise it, so it is not mistaken for a connection's socket.
    if (fd == wakeup_.fd()) return;
    if (fd == server_socket_) { if (ev.events & PollIn) do_accept(); return; }
    if (mux_ && fd == mux_->socket()) {
        // Any event, not just PollIn. An error on a datagram socket belongs to one
        // datagram — Windows reports an ICMP complaint about an earlier send on the
        // *next* receive — and not to the socket, which stays usable; the cure is
        // therefore to read, which surfaces or clears it and drains whatever queued
        // up behind it. Treating PollErr as "nothing to do" would strand every
        // datagram after it, since nothing else here ever re-arms this socket.
        //
        // Stopped short of draining: come straight back rather than waiting for the
        // next datagram to re-arm an edge-triggered poller.
        if (mux_->on_readable()) wakeup_.signal();
        return;
    }

    auto it = fd_to_conn_.find(fd);
    if (it == fd_to_conn_.end()) return;
    dispatch_events(it->second, ev.events);
}

void Reactor::dispatch_events(ConnId id, uint32_t events) {
    Connection* conn = find(id);
    if (!conn) return;
    if (conn->state() == ConnState::Closing || conn->state() == ConnState::Closed) return;
    // Condemned earlier this turn, just not torn down yet — process_pending_close()
    // runs at the end of the turn, so events polled alongside the one that closed it
    // would otherwise still be delivered, and the connection could change state
    // *after* the decision to close it was taken against the state it had.
    //
    // Which is not merely wasted work on bytes about to be dropped. cancel_dial()
    // spares an attempt that has established; let one finish its handshake here,
    // just after that check found it still handshaking, and it reaches the peer
    // table as a duplicate and supersedes the sibling that beat it — while itself
    // still standing condemned. Both are then gone at the end of the turn and the
    // peer is lost, which is the very failure the cancel/close split exists to
    // prevent. The map is empty on every turn that closes nothing, nearly all of them.
    if (!pending_close_.empty() && pending_close_.count(id)) return;

    // Read first, and only then act on a hang-up or an error. Either can be
    // reported with the peer's last bytes still waiting: kqueue raises EV_EOF the
    // moment the FIN arrives, buffered data or not, and epoll raises EPOLLHUP /
    // EPOLLERR beside EPOLLIN for data followed by a reset. Those bytes are owed to
    // the application, and reading is also what tells a clean end from a broken
    // one — the read itself meets the FIN (PeerClosed) or the reset (its error).
    // on_error() is left for what the read did not settle: an error with nothing
    // to read, or a hang-up on a connection that is still not done.
    bool keep = true;
    if (events & PollIn)                          keep = conn->on_readable();
    if (keep && (events & (PollErr | PollHup)))   keep = conn->on_error();
    if (keep && (events & PollOut))               keep = conn->on_writable();

    if (!keep) mark_for_close(id, conn->close_reason());
}

void Reactor::dispatch_link_events(ConnId id, uint32_t events) {
    dispatch_events(id, events);
}

void Reactor::schedule_maintenance() {
    timers_.schedule(kMaintenanceInterval, [this] {
        // Connections being torn down this tick are still in conns_; the sweep is
        // read-only with respect to the map, and on_maintenance_tick() never closes.
        for (auto& [id, conn] : conns_) conn->on_maintenance_tick();
        schedule_maintenance();
    });
}

void Reactor::schedule_path_sample() {
    timers_.schedule(path_sample_interval_, [this] {
        // By id rather than over the map: the delegate hands each sample to
        // application callbacks, and what they do — a send that trips the slow-
        // consumer mark, a disconnect — must not invalidate the walk.
        std::vector<ConnId> ids;
        ids.reserve(conns_.size());
        for (const auto& [id, conn] : conns_)
            if (conn->state() == ConnState::Established) ids.push_back(id);
        for (ConnId id : ids) {
            auto it = conns_.find(id);
            if (it == conns_.end() || it->second->state() != ConnState::Established) continue;
            const PathStats stats = it->second->sample_path();
            if (stats.valid) delegate_.on_path_sample(*it->second, stats);
        }
        schedule_path_sample();
    });
}

void Reactor::do_accept() {
    // Level-triggered: drain all pending connections this tick. Use a raw,
    // non-logging accept — accept_client() logs an error on every EWOULDBLOCK,
    // which is the normal "no more pending" signal here.
    while (true) {
        socket_t client = ::accept(server_socket_, nullptr, nullptr);
        if (!is_valid_socket(client)) break;  // EWOULDBLOCK / error → done this tick
        suppress_sigpipe(client);  // not inherited from the listener; raw accept()

        // Admission control: refuse new inbound peers when at capacity, before
        // paying any handshake cost. Keep draining the backlog so the listener
        // doesn't stay readable. The precise per-peer cap is enforced again at
        // on_established (this coarse gate can't yet know the remote's identity).
        if (!delegate_.admit_inbound()) {
            close_socket(client);
            continue;
        }

        Connection* conn = adopt(over_stream(std::make_unique<TcpLink>(client, *this), ConnRole::Inbound),
                                 ConnRole::Inbound, next_conn_id_.fetch_add(1, std::memory_order_relaxed));
        if (!conn) { close_socket(client); continue; }
        conn->start_handshake();  // accepted sockets are already connected
    }
}

bool Reactor::admit_inbound() {
    // Same coarse admission gate the TCP listener applies, for the same reason:
    // turn a flood away before any handshake work is done for it. The mux asks
    // before it answers an Initial, which is where a datagram dial costs a DH.
    return delegate_.admit_inbound();
}

ConnId Reactor::adopt_inbound(std::unique_ptr<Transport> transport) {
    // Asked again: the gate is cheap, and the answer may have changed since.
    if (!delegate_.admit_inbound()) return kInvalidConnId;

    const ConnId id = next_conn_id_.fetch_add(1, std::memory_order_relaxed);
    Connection* conn = adopt(std::move(transport), ConnRole::Inbound, id);
    if (!conn) return kInvalidConnId;
    conn->start_handshake();  // an accepted connection has its dialer's first message
    return id;
}

bool Reactor::adopt_relayed(ConnId id, std::unique_ptr<Transport> transport) {
    // Admitted when the circuit was accepted (CircuitService::expect_relayed).
    Connection* conn = adopt(std::move(transport), ConnRole::Inbound, id);
    if (!conn) return false;   // closed while it was on its way
    conn->start_handshake();
    return true;
}

bool Reactor::resolve_dial(ConnId id) {
    if (id > resolved_watermark_) resolved_watermark_ = id;
    return cancelled_dials_.erase(id) > 0;
}

std::unique_ptr<Transport> Reactor::over_stream(std::unique_ptr<Link> link, ConnRole role) {
    return std::make_unique<StreamTransport>(std::move(link), role, security_);
}

Connection* Reactor::adopt(std::unique_ptr<Transport> transport, ConnRole role, ConnId id) {
    // A dial cancelled while its task sat in the queue never becomes a connection;
    // dropping `transport` here is what actually calls the attempt off.
    if (resolve_dial(id)) return nullptr;

    const socket_t fd = transport->fd();
    if (is_valid_socket(fd)) {
        set_socket_nonblocking(fd);
        // Only a TCP link has a socket of its own, so this reaches exactly the
        // sockets these two apply to. Nagle can go because the transport already
        // aggregates a turn's messages into one write (see set_tcp_nodelay); the low
        // mark keeps the kernel from taking more than it is about to send, so the
        // transport's queue — where messages are still reordered by priority — is
        // where the backlog waits.
        set_tcp_nodelay(fd);
        set_tcp_notsent_lowat(fd, kTcpNotsentLowat);
    }

    auto conn = std::make_unique<Connection>(id, std::move(transport), role, *this, delegate_);
    Connection* raw = conn.get();

    conns_.emplace(id, std::move(conn));
    conn_count_.fetch_add(1, std::memory_order_relaxed);

    if (is_valid_socket(fd)) {
        fd_to_conn_.emplace(fd, id);
        // Inbound sockets are connected: watch for readable. Outbound sockets are
        // still connecting: watch for writable, which signals connect completion.
        poller_->add(fd, role == ConnRole::Inbound ? PollIn : PollOut);
    }

    // Reap connections that never reach Established (stuck connect or handshake).
    TimerId timer = timers_.schedule(kEstablishTimeout, [this, id] {
        auto it = conns_.find(id);
        if (it == conns_.end()) return;
        const ConnState st = it->second->state();
        if (st != ConnState::Established && st != ConnState::Closing && st != ConnState::Closed) {
            mark_for_close(id, st == ConnState::Connecting ? CloseReason::ConnectFailed
                                                           : CloseReason::HandshakeFailed);
        }
    });
    raw->set_establish_timer(timer);
    return raw;
}

// ── Teardown ────────────────────────────────────────────────────────────────

void Reactor::mark_for_close(ConnId id, CloseReason reason) {
    pending_close_.emplace(id, reason);  // first reason wins
}

void Reactor::flush_dirty() {
    // Swapped out first: a flush can close a connection, and a close can queue
    // further work — none of which should extend the batch being walked.
    //
    // Looped, because a flush can also *book another one*: writing a relayed
    // circuit hands its bytes to the connection carrying it (see
    // transport/relay_link.h), which books its own flush from inside this one. A
    // single pass would leave those bytes queued until the next turn of the loop —
    // i.e. behind a poll wait — adding tens of milliseconds to every hop of a
    // relayed path. The bound is a backstop against a pathological chain, not an
    // expected limit: honest work needs two passes at most.
    std::vector<ConnId> batch;
    for (int pass = 0; pass < kMaxFlushPasses && !dirty_.empty(); ++pass) {
        batch.clear();
        batch.swap(dirty_);
        for (const ConnId id : batch) {
            Connection* conn = find(id);
            if (!conn) continue;                                   // gone since it booked
            if (conn->state() != ConnState::Established) continue;  // closing; nothing to owe
            if (!conn->flush_pending()) mark_for_close(id, conn->close_reason());
        }
    }
}

void Reactor::process_pending_close() {
    if (pending_close_.empty()) return;
    auto batch = std::move(pending_close_);
    pending_close_.clear();
    for (const auto& [id, reason] : batch) remove(id, reason);
}

void Reactor::remove(ConnId id, CloseReason reason) {
    auto it = conns_.find(id);
    if (it == conns_.end()) return;

    std::unique_ptr<Connection> conn = std::move(it->second);
    conns_.erase(it);

    const socket_t fd = conn->socket();
    if (is_valid_socket(fd)) {
        fd_to_conn_.erase(fd);
        poller_->remove(fd);
    }
    conn->cancel_establish_timer();  // stop the reaper before this fd can be reused
    conn_count_.fetch_sub(1, std::memory_order_relaxed);

    DEGITX_LOG_DEBUG(kLogReactor, "Connection {} closed ({})", id, to_string(reason));
    conn->shutdown_link(reason);     // let the transport say goodbye / flush
    delegate_.on_closed(*conn, reason);
    if (is_valid_socket(fd)) close_socket(fd);
    // ~Connection here releases the transport, which is what hands a UDP
    // connection back to the mux (to linger briefly or go straight away).
}

void Reactor::shutdown_connections() {
    for (auto& [id, conn] : conns_) {
        const socket_t fd = conn->socket();
        if (is_valid_socket(fd)) poller_->remove(fd);
        conn->shutdown_link(CloseReason::ReactorShutdown);
        delegate_.on_closed(*conn, CloseReason::ReactorShutdown);
        if (is_valid_socket(fd)) close_socket(fd);
    }
    conns_.clear();
    fd_to_conn_.clear();
    pending_close_.clear();
    cancelled_dials_.clear();
    conn_count_.store(0, std::memory_order_relaxed);
}

} // namespace librats
