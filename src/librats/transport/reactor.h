#pragma once

// Reactor: one thread, and every connection assigned to it.
//
// A connection's state belongs to that thread alone, so the data path has no locks. Other threads
// reach it only through
//
//   execute(task)  runs a closure on the reactor's thread: at once when that is the caller's, and
//                  otherwise as post() does;
//   post(task)     always later, in order;
//
// and the calls below that are for any thread, which do one or the other.
//
// What drives it is a degitx::async::EventLoop. The reactor is the layer above: the table of
// connections by ConnId, what is done once per turn of the loop, and the datagram transport's mux.
// The loop is there from open() for the reactor's life, stopped or not, so a late post() from a
// thread that does not know of the stop has somewhere to go; its thread runs from start() to
// stop(). The loop of a pool's first reactor is also the node's control loop (node/runtime.h).
//
// — A turn —
// Frames that a turn's events, tasks and timers queue are written together at its end, one write
// per connection, and the connections it condemned are torn down then, so that nothing is destroyed
// under the code that is still working on it. The first thing in a turn that needs this books the
// end of it (book_turn); a turn that leaves nothing behind costs nothing.
//
// — Two transports —
// A TCP connection has a socket of its own, which its link watches (transport/tcp_link.h). All UDP
// connections share one, owned by the UdpMux, which reads the datagrams and hands each connection
// the events a socket would have given it. From dispatch_link_events() down the two are alike. Both
// listeners are optional. Only the reactor that owns the mux can dial over UDP, which is why the
// pool sends such dials to it (transport/reactor_pool.h).

#include "librats/core/address.h"
#include "librats/core/io_events.h"
#include "librats/core/result.h"
#include "librats/core/types.h"
#include "librats/security/handshaker.h"
#include "librats/transport/connection.h"
#include "librats/transport/link.h"
#include "librats/transport/udp_mux.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/loop_thread.hpp>
#include <degitx/net/tcp.hpp>
#include <degitx/net/udp.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace degitx::async {
class ThreadPool;
} // namespace degitx::async

namespace librats {

class Reactor final : public UdpMuxDelegate {
public:
    using Task = std::function<void()>;

    // `index`: its place in the pool. `delegate` hears of every connection, on this thread;
    // `security` makes the handshakes.
    Reactor(uint8_t index, ConnectionDelegate& delegate, SecurityProvider& security);
    Reactor(const Reactor&) = delete;
    Reactor& operator=(const Reactor&) = delete;
    Reactor(Reactor&&) = delete;
    Reactor& operator=(Reactor&&) = delete;
    ~Reactor() override; // stops it

    // — setting up, by one thread, before start() —

    // Makes the loop, which the listening sockets are then opened on. Fails when the system has no
    // descriptor to give. Once made the loop stays: calling this again does nothing.
    [[nodiscard]] Status open();
    [[nodiscard]] degitx::async::EventLoop& loop() const;

    // Sockets on loop(), for one run: stop() closes them.
    void listen(degitx::net::TcpListener listener);
    // With a datagram socket the reactor can accept and dial over UDP. `family` is what the socket
    // can reach. Every connection on it runs `congestion`, under `limits`.
    void listen_udp(degitx::net::UdpSocket socket, AddressFamily family,
                    CongestionAlgorithm congestion = CongestionAlgorithm::Bbr,
                    const UdpMuxLimits& limits = {});

    // Samples every established connection's path this often for
    // ConnectionDelegate::on_path_sample. Zero, the default, samples nothing.
    void sample_paths(std::chrono::milliseconds every) noexcept { path_sample_interval_ = every; }

    // Starts the thread. Dials by host name are resolved on `resolver`, which must be there until
    // stop() returns; without one only numeric addresses can be dialed.
    [[nodiscard]] Status start(degitx::async::ThreadPool* resolver = nullptr);
    // Runs what was posted before, closes every connection and socket, and ends the thread. The
    // reactor can be started again.
    void stop();

    // — from any thread —

    template <class F>
    void execute(F&& task) {
        if (on_reactor_thread()) {
            std::forward<F>(task)();
        } else {
            post(std::forward<F>(task));
        }
    }
    // Before open() there is nowhere to run `task`, and it is dropped. After stop() it waits for
    // the next start(), if there is one.
    template <class F>
    void post(F&& task);
    [[nodiscard]] bool on_reactor_thread() const noexcept;

    [[nodiscard]] uint8_t index() const noexcept { return index_; }
    [[nodiscard]] bool has_udp() const noexcept { return has_udp_.load(std::memory_order_acquire); }
    // About how many connections there are.
    [[nodiscard]] size_t connection_count() const noexcept {
        return conn_count_.load(std::memory_order_relaxed);
    }

    // Dials `host`, a name or a numeric address. Returns the ConnId the connection will have,
    // before anything has been done for it: the caller can call the attempt off from the start
    // (cancel_dial), which is how the node races one transport against another. kInvalidConnId
    // without the transport. An attempt that never became a connection ends with
    // ConnectionDelegate::on_dial_aborted. `profile` is how hard a datagram dial repeats itself.
    ConnId connect(std::string host, uint16_t port, TransportKind kind = TransportKind::Tcp,
                   DialProfile profile = {});
    // Drops a dial that lost its race, but only while it is one. An attempt that has established is
    // one of possibly several links to a peer, and which of those survives is the peer table's
    // call, made alike at both ends.
    void cancel_dial(ConnId id, CloseReason reason);
    void close(ConnId id, CloseReason reason);

    // Sends a frame to each of `to` that is established, with Connection::send's arguments. They
    // are named because a peer may have a second link open beside the one it is reached over, and
    // would get the frame twice.
    void broadcast(FrameHeader header, std::shared_ptr<const Bytes> payload, std::vector<ConnId> to,
                   Deadline deadline = {}, uint64_t tag = 0, uint8_t rank = 0);

    // — connections over a link somebody else made (a relayed circuit) — from any thread —
    //
    // The bytes of a circuit come out of another peer's connection, so the module that speaks the
    // relay protocol makes the Link and feeds it; the reactor learns nothing of relaying. A circuit
    // belongs on the reactor that has its carrier's connection, which the caller sees to: all of
    // its bytes are then handled by one thread.

    // Reserves the id of a connection to come, so that it can be woken and closed from the start.
    [[nodiscard]] ConnId reserve_conn_id() noexcept {
        return next_conn_id_.fetch_add(1, std::memory_order_relaxed);
    }
    // `connected`: the far end is there already, and the handshake starts at once. Otherwise the
    // connection waits for a kWritable from wake().
    void adopt_link(ConnId id, std::unique_ptr<Link> link, ConnRole role, bool connected);
    // What a socket's events would tell the connection. Nothing happens for an id that is gone.
    void wake(ConnId id, IoEvents events);

    // — connections whose packets a relay forwards (udp_mux.h, "Relayed connections") — from any
    //   thread —
    //
    // `carrier` is the datagram connection to the relay, or at the relay to each end: its address
    // is where the forwarded packets travel. When it is no datagram connection here nothing
    // happens, and the circuit handed over is ended.

    // Dials through the relay, under the dialer's id `cid`, as the connection `id`.
    void connect_relayed(ConnId id, ConnId carrier, udp::Cid cid, ForwardedCircuit circuit);
    // Takes the dial for `cid` that will come through `carrier` as the inbound connection `id`.
    void expect_relayed(ConnId id, ConnId carrier, udp::Cid cid, ForwardedCircuit circuit);
    // See UdpMux::forward. Follows an end whose connection moves.
    void forward_datagrams(ConnId dialer, ConnId responder, udp::Cid cid,
                           std::shared_ptr<std::atomic<uint64_t>> bytes, uint64_t rate,
                           uint64_t burst);
    void stop_forwarding(udp::Cid cid);

    // — the shared datagram socket — nothing happens without one —

    // This host's network has changed: every connection says something, so that its peer sees where
    // we are now. From any thread.
    void nudge_datagram_peers();
    // Datagrams of another protocol (UdpMux::on_foreign, send_foreign). The handler is set before
    // start() and runs on this thread; sending is for any.
    void on_foreign_datagram(UdpMux::ForeignHandler handler);
    void send_foreign_datagram(const Address& to, Bytes datagram);

    // — on the reactor's thread —

    [[nodiscard]] Connection* find(ConnId id) noexcept;
    // Runs `task` once, after `delay`. Forgotten by stop().
    void schedule(std::chrono::milliseconds delay, Task task);
    // `id` has queued frames that the end of this turn should write. For Connection::send.
    void mark_dirty(ConnId id);

    // — UdpMuxDelegate, and the events of TCP links —
    bool admit_inbound() override;
    ConnId adopt_inbound(std::unique_ptr<Transport> transport) override;
    bool adopt_relayed(ConnId id, std::unique_ptr<Transport> transport) override;
    void dispatch_link_events(ConnId id, IoEvents events) override;
    void flush_soon() override { book_turn(); }

private:
    struct Dial; // what a dial was asked for

    struct Delayed {
        degitx::async::Timer timer;
        Task task;
    };

    // From connect() to a connection: look the name up unless it is an address, then dial what it
    // stands for.
    void start_dial(std::unique_ptr<Dial> dial);
    void resolve(std::unique_ptr<Dial> dial);
    void dial_udp(const Dial& dial, const std::vector<IpAddress>& addresses);
    void dial_tcp(const Dial& dial, const std::vector<IpAddress>& addresses);
    void abort_dial(const Dial& dial);
    // The dial `id` is no longer on its way to this thread. Returns whether it was cancelled there.
    bool resolve_dial(ConnId id);
    // `spare_established` leaves a connection alone that has finished its handshake.
    void close_conn(ConnId id, CloseReason reason, bool spare_established);

    void accept_pending();
    Connection* adopt(std::unique_ptr<Transport> transport, ConnRole role, ConnId id);
    // The transport of every byte stream: TCP sockets and relayed circuits.
    std::unique_ptr<Transport> over_stream(std::unique_ptr<Link> link, ConnRole role);
    // Where the datagram connection `id` sends to; nullopt for any other.
    [[nodiscard]] std::optional<Address> datagram_peer(ConnId id);

    void book_turn();
    void end_turn();
    void flush_dirty();
    void mark_for_close(ConnId id, CloseReason reason);
    void process_pending_close();
    void remove(ConnId id, CloseReason reason);
    void sweep();
    void sample_all_paths();
    // Ends everything this reactor has: what stop() does on the thread itself.
    void shut_down();

    uint8_t index_;
    ConnectionDelegate& delegate_;
    SecurityProvider& security_;
    std::chrono::milliseconds path_sample_interval_{0};

    // Before everything that has a watch or a timer on it.
    std::unique_ptr<degitx::async::LoopThread> thread_;
    std::atomic<degitx::async::EventLoop*> loop_{nullptr}; // thread_'s, for any thread
    degitx::async::ThreadPool* resolver_ = nullptr;

    degitx::net::TcpListener listener_;
    // Before conns_: the transport of a datagram connection tells the mux when it goes.
    std::unique_ptr<UdpMux> mux_;
    std::unordered_map<ConnId, std::unique_ptr<Connection>> conns_;

    // Connections with frames to write and connections to tear down at the end of this turn. Ids,
    // so that one gone in between is simply not found.
    std::vector<ConnId> dirty_;
    std::vector<ConnId> writing_; // what flush_dirty() took from it; keeps its memory
    std::unordered_map<ConnId, CloseReason> pending_close_;
    bool turn_booked_ = false;

    // Dials whose name is being looked up. The lookup holds its mark weakly: one called off before a
    // thread got to it is not made.
    std::unordered_map<ConnId, std::shared_ptr<std::monostate>> resolving_;
    // Dials cancelled before start_dial() ran for them, and the highest id it has run for: at or
    // below that one, an id needs no such note.
    std::unordered_set<ConnId> cancelled_dials_;
    ConnId resolved_watermark_ = 0;

    std::list<Delayed> delayed_;
    degitx::async::Timer sweep_timer_;
    degitx::async::Timer sample_timer_;
    bool down_ = true; // between stop() and open(): nothing new is taken on

    std::atomic<ConnId> next_conn_id_{1};
    std::atomic<size_t> conn_count_{0};
    std::atomic<bool> has_udp_{false};
};

template <class F>
void Reactor::post(F&& task) {
    using Target = std::decay_t<F>;
    degitx::async::EventLoop* const loop = loop_.load(std::memory_order_acquire);
    if (loop == nullptr) {
        return;
    }
    if constexpr (sizeof(Target) <= degitx::async::EventLoop::Task::kCapacity &&
                  std::is_nothrow_move_constructible_v<Target>) {
        loop->post(std::forward<F>(task));
    } else {
        loop->post([boxed = std::make_unique<Target>(std::forward<F>(task))] { (*boxed)(); });
    }
}

} // namespace librats
