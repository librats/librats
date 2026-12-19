#include <gtest/gtest.h>

#include "librats/transport/reactor.h"
#include "librats/transport/connection.h"
#include "librats/wire/frame.h"
#include "librats/security/identity.h"
#include "librats/security/noise_security.h"
#include "librats/security/plaintext_security.h"
#include "librats/transport/tcp_link.h"
#include "test_loopback.h"
#include "test_status.h"

#include <degitx/async/thread_pool.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <netinet/in.h>
#include <netinet/tcp.h>   // TCP_NOTSENT_LOWAT
#include <sys/resource.h>
#endif

using namespace librats;
using namespace std::chrono_literals;

namespace {

template <typename Pred>
bool wait_for(Pred pred, std::chrono::milliseconds timeout = 15s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(1ms);
    }
    return pred();
}

/// Server-side delegate: bounce every frame straight back to the sender.
class EchoDelegate : public ConnectionDelegate {
public:
    void on_established(Connection&) override { established_++; }
    void on_frame(Connection& conn, const Frame& frame) override {
        conn.send(frame.header, frame.payload);
    }
    void on_closed(Connection&, CloseReason) override { closed_++; }
    std::atomic<int> established_{0};
    std::atomic<int> closed_{0};
};

/// Client-side delegate: record establishment, the remote id, and echoed payloads.
class CollectDelegate : public ConnectionDelegate {
public:
    void on_established(Connection& conn) override {
        last_conn_id_.store(conn.id());
        secure_.store(conn.is_secure());
        { std::lock_guard<std::mutex> lock(mutex_); remote_id_ = conn.remote_id(); }
        established_++;
    }
    void on_frame(Connection&, const Frame& frame) override {
        { std::lock_guard<std::mutex> lock(mutex_);
          received_.emplace_back(reinterpret_cast<const char*>(frame.payload.data()),
                                 frame.payload.size()); }
        frames_++;
    }
    void on_closed(Connection&, CloseReason) override { closed_++; }

    std::atomic<int>    established_{0};
    std::atomic<int>    frames_{0};
    std::atomic<int>    closed_{0};
    std::atomic<bool>   secure_{false};
    std::atomic<ConnId> last_conn_id_{kInvalidConnId};
    std::mutex               mutex_;
    PeerId                   remote_id_;
    std::vector<std::string> received_;
};

/// Client-side delegate that also records every low-water crossing it is told
/// about, in order.
class WritabilityDelegate : public CollectDelegate {
public:
    void on_writable_changed(Connection&, bool writable) override {
        std::lock_guard<std::mutex> lock(writable_mutex_);
        crossings_.push_back(writable);
    }
    std::vector<bool> crossings() {
        std::lock_guard<std::mutex> lock(writable_mutex_);
        return crossings_;
    }
    std::mutex        writable_mutex_;
    std::vector<bool> crossings_;
};

/// Raise the soft descriptor limit towards `wanted` and report what is available.
///
/// A single-process client+server test burns TWO descriptors per connection (the
/// dialled socket and the accepted one), so a 1000-connection run needs ~2000 —
/// well past the 1024 soft limit a login session commonly carries. Past the limit
/// socket()/accept() simply fail with EMFILE, which surfaces only as connections
/// that never establish, i.e. as a wait timeout with no visible error. Ask for
/// exactly what the test needs (not the hard limit: macOS caps the real ceiling at
/// kern.maxfilesperproc regardless of what RLIMIT_NOFILE claims).
size_t raise_fd_limit(size_t wanted) {
#ifdef _WIN32
    return wanted;  // Windows sockets are not charged against a per-process fd limit
#else
    rlimit rl{};
    if (::getrlimit(RLIMIT_NOFILE, &rl) != 0) return wanted;  // unknown: let the test run
    if (rl.rlim_cur < static_cast<rlim_t>(wanted)) {
        rlimit want = rl;
        want.rlim_cur = (rl.rlim_max == RLIM_INFINITY)
                            ? static_cast<rlim_t>(wanted)
                            : (std::min)(rl.rlim_max, static_cast<rlim_t>(wanted));
        if (::setrlimit(RLIMIT_NOFILE, &want) == 0) rl = want;
    }
    return rl.rlim_cur == RLIM_INFINITY ? wanted : static_cast<size_t>(rl.rlim_cur);
#endif
}

/// Have `server` listen, and start it. The port.
uint16_t serve(Reactor& server) {
    EXPECT_OK(server.open());
    auto listener = librats_test::loopback_listener(server.loop());
    const uint16_t port = librats_test::port_of(listener);
    server.listen(std::move(listener));
    EXPECT_OK(server.start());
    return port;
}

} // namespace

// A single round trip over a plaintext handshake.
TEST(ReactorTest, EchoesSingleFrame) {
    Identity sid = Identity::generate(), cid = Identity::generate();
    PlaintextSecurity ssec(sid), csec(cid);

    EchoDelegate echo;
    Reactor server(0, echo, ssec);
    const uint16_t port = serve(server);

    CollectDelegate collect;
    Reactor client(1, collect, csec);
    ASSERT_OK(client.start());

    client.connect("127.0.0.1", port);
    ASSERT_TRUE(wait_for([&] { return collect.established_.load() == 1; }))
        << "client never established";

    const ConnId conn = collect.last_conn_id_.load();
    const std::string msg = "hello reactor";
    client.execute([&, conn] { if (auto* c = client.find(conn)) c->send(0, ByteView(msg)); });

    ASSERT_TRUE(wait_for([&] { return collect.frames_.load() >= 1; })) << "no echo";
    {
        std::lock_guard<std::mutex> lock(collect.mutex_);
        ASSERT_EQ(collect.received_.size(), 1u);
        EXPECT_EQ(collect.received_[0], msg);
    }

    client.stop();
    server.stop();
}

// An encrypted round trip: each side learns the other's self-certifying PeerId,
// and the bytes on the wire are ciphertext.
TEST(ReactorTest, EncryptedEchoWithNoise) {
    Identity sid = Identity::generate(), cid = Identity::generate();
    NoiseSecurity ssec(sid), csec(cid);

    EchoDelegate echo;
    Reactor server(0, echo, ssec);
    const uint16_t port = serve(server);

    CollectDelegate collect;
    Reactor client(1, collect, csec);
    ASSERT_OK(client.start());

    client.connect("127.0.0.1", port);
    ASSERT_TRUE(wait_for([&] { return collect.established_.load() == 1; }))
        << "encrypted handshake never completed";

    EXPECT_TRUE(collect.secure_.load());
    {
        std::lock_guard<std::mutex> lock(collect.mutex_);
        EXPECT_EQ(collect.remote_id_, sid.id);  // client proved the server's identity
    }

    const ConnId conn = collect.last_conn_id_.load();
    const std::string msg = "secret payload";
    client.execute([&, conn] { if (auto* c = client.find(conn)) c->send(0, ByteView(msg)); });

    ASSERT_TRUE(wait_for([&] { return collect.frames_.load() >= 1; })) << "no echo";
    std::lock_guard<std::mutex> lock(collect.mutex_);
    ASSERT_EQ(collect.received_.size(), 1u);
    EXPECT_EQ(collect.received_[0], msg);

    client.stop();
    server.stop();
}

#ifdef TCP_NOTSENT_LOWAT
// The kernel's unsent backlog is kept short on every TCP connection, so a
// message the transport has not written yet can still be overtaken by a more
// urgent one, instead of waiting behind a send buffer it has already filled.
TEST(ReactorTest, TcpConnectionsKeepTheKernelsUnsentBacklogShort) {
    Identity id = Identity::generate();
    PlaintextSecurity sec(id);
    CollectDelegate collect;
    Reactor reactor(0, collect, sec);
    ASSERT_OK(reactor.open());

    const auto listener = librats_test::loopback_listener(reactor.loop());
    auto socket = degitx::net::TcpSocket::start_connect(
        reactor.loop(), librats_test::loopback(librats_test::port_of(listener)));
    ASSERT_OK(socket);
    const auto handle = static_cast<int>(socket->native_handle());
    const TcpLink link(*std::move(socket), reactor);

    int value = 0;
    socklen_t len = sizeof(value);
    ASSERT_EQ(getsockopt(handle, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &value, &len), 0);
    EXPECT_GT(value, 0) << "TCP_NOTSENT_LOWAT was not set";
    EXPECT_LE(value, 256 * 1024) << "the kernel may hold a long unsent backlog";
}
#endif

// Many frames on one connection arrive in order and intact.
TEST(ReactorTest, EchoesManyFramesInOrder) {
    Identity sid = Identity::generate(), cid = Identity::generate();
    PlaintextSecurity ssec(sid), csec(cid);

    EchoDelegate echo;
    Reactor server(0, echo, ssec);
    const uint16_t port = serve(server);

    CollectDelegate collect;
    Reactor client(1, collect, csec);
    ASSERT_OK(client.start());

    client.connect("127.0.0.1", port);
    ASSERT_TRUE(wait_for([&] { return collect.established_.load() == 1; }));

    const ConnId conn = collect.last_conn_id_.load();
    constexpr int kCount = 500;
    client.execute([&, conn] {
        auto* c = client.find(conn);
        if (!c) return;
        for (int i = 0; i < kCount; ++i) c->send(0, ByteView(std::to_string(i)));
    });

    ASSERT_TRUE(wait_for([&] { return collect.frames_.load() >= kCount; }))
        << "got " << collect.frames_.load() << "/" << kCount;

    std::lock_guard<std::mutex> lock(collect.mutex_);
    ASSERT_EQ(collect.received_.size(), static_cast<size_t>(kCount));
    for (int i = 0; i < kCount; ++i)
        EXPECT_EQ(collect.received_[static_cast<size_t>(i)], std::to_string(i));

    client.stop();
    server.stop();
}

// The two halves of one backlog: what a connection has queued, and what a caller
// on another thread has already handed to this reactor but that has not reached
// send() yet (Node charges that to the peer's in-transit counter before it posts
// the task, and discharges it in the task just before the frame is queued).
//
// They have to be weighed together, because send()'s answer is given from the
// counter — a caller in a tight loop can be several messages ahead of the reactor,
// and telling it "there is room" on a queue that has not seen those messages yet
// is how a peer gets dropped as a slow consumer without warning. The other
// direction is worse: if the connection weighed only its own queue, a caller
// stopped by the charge alone would be waiting for an opening from a queue that
// never crossed anything, and would wait for ever. So the charge must both raise
// the mark and, when it drains, report the opening.
TEST(ReactorTest, WeighsInTransitBytesWithTheSendQueue) {
    Identity sid = Identity::generate(), cid = Identity::generate();
    PlaintextSecurity ssec(sid), csec(cid);

    EchoDelegate echo;
    Reactor server(0, echo, ssec);
    const uint16_t port = serve(server);

    WritabilityDelegate collect;
    Reactor client(1, collect, csec);
    ASSERT_OK(client.start());

    client.connect("127.0.0.1", port);
    ASSERT_TRUE(wait_for([&] { return collect.established_.load() == 1; }));
    const ConnId conn = collect.last_conn_id_.load();

    auto in_transit = std::make_shared<std::atomic<size_t>>(0);
    constexpr size_t kHigh = 64 * 1024;   // ⇒ a 16 KiB low-water mark
    constexpr size_t kLow  = kHigh / 4;

    client.execute([&, conn] {
        auto* c = client.find(conn);
        ASSERT_NE(c, nullptr);
        c->set_send_high_water(kHigh);
        c->set_in_transit(in_transit);
        EXPECT_TRUE(c->writable()) << "an idle connection reported no room";
    });

    // A charge that has not reached send() yet, and one tiny frame behind it. The
    // frame alone is nowhere near the mark; the charge is what takes the backlog
    // over it, and the connection must say so.
    std::atomic<bool> stopped{false};
    // Set last, so waiting on it publishes `stopped` too. The crossing is NOT a
    // usable signal here: the delegate is called from *inside* send(), so a waiter
    // woken by it can read `stopped` before send() has even returned — and it is
    // woken at exactly that moment, since crossings() hands the lock straight over.
    std::atomic<bool> answered{false};
    client.execute([&, conn] {
        auto* c = client.find(conn);
        ASSERT_NE(c, nullptr);
        in_transit->store(2 * kLow, std::memory_order_relaxed);
        stopped = !c->send(0, ByteView(std::string("tiny")));
        answered = true;
    });
    ASSERT_TRUE(wait_for([&] { return answered.load(); })) << "the send never ran";
    ASSERT_TRUE(wait_for([&] { return !collect.crossings().empty(); }))
        << "the in-transit charge crossed the mark and nothing was reported";
    EXPECT_TRUE(stopped.load()) << "send() offered more room than the backlog had";
    EXPECT_EQ(collect.crossings().front(), false);

    // The charged bytes arrive: discharged, then queued — which is the order the
    // reactor task uses, so they are never counted twice and never uncounted. The
    // queue drains them within the turn, so the backlog is back under the mark and
    // the opening is owed to whoever was stopped above.
    const std::string arrived(2 * kLow, 'x');
    client.execute([&, conn] {
        auto* c = client.find(conn);
        ASSERT_NE(c, nullptr);
        in_transit->store(0, std::memory_order_relaxed);
        c->send(0, ByteView(arrived));
    });
    ASSERT_TRUE(wait_for([&] { return collect.crossings().size() >= 2; }))
        << "the backlog drained and the opening was never reported — a sender that "
           "stopped when it was told to would wait for ever";
    EXPECT_EQ(collect.crossings()[1], true);

    client.stop();
    server.stop();
}

// Scale check: 1000 concurrent connections, each gets one echoed frame.
TEST(ReactorTest, Sustains1000Connections) {
    constexpr int kConns = 1000;

    // 2 fds per connection, plus slack for the listener, two epolls and two Notifiers.
    constexpr size_t kNeededFds = 2 * kConns + 64;
    const size_t fd_limit = raise_fd_limit(kNeededFds);
    if (fd_limit < kNeededFds)
        GTEST_SKIP() << kConns << " connections need " << kNeededFds
                     << " descriptors; the hard limit allows only " << fd_limit
                     << " (raise `ulimit -n`)";

    Identity sid = Identity::generate(), cid = Identity::generate();
    PlaintextSecurity ssec(sid), csec(cid);

    EchoDelegate echo;
    Reactor server(0, echo, ssec);
    const uint16_t port = serve(server);

    CollectDelegate collect;
    Reactor client(1, collect, csec);
    ASSERT_OK(client.start());

    // Dial in waves so in-flight (not-yet-accepted) connects stay bounded —
    // isolates steady-state capacity from a transient connect storm.
    constexpr int kWave = 100;
    const auto t0 = std::chrono::steady_clock::now();
    for (int sent = 0; sent < kConns; sent += kWave) {
        const int n = (std::min)(kWave, kConns - sent);
        for (int i = 0; i < n; ++i) client.connect("127.0.0.1", port);
        ASSERT_TRUE(wait_for([&] { return collect.established_.load() >= sent + n; }, 20s))
            << "established " << collect.established_.load() << " after dialing " << (sent + n);
    }
    const auto t_conn = std::chrono::steady_clock::now();

    client.execute([&] {
        for (ConnId id = 1; id <= static_cast<ConnId>(kConns); ++id)
            if (auto* c = client.find(id)) c->send(0, ByteView(std::string("ping")));
    });
    ASSERT_TRUE(wait_for([&] { return collect.frames_.load() == kConns; }, 20s))
        << "echoed " << collect.frames_.load() << "/" << kConns;
    const auto t_echo = std::chrono::steady_clock::now();

    const auto connect_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t_conn - t0).count();
    const auto echo_ms    = std::chrono::duration_cast<std::chrono::milliseconds>(t_echo - t_conn).count();
    std::cout << "[ reactor ] " << kConns << " connections established in " << connect_ms
              << " ms; " << kConns << " round-trips in " << echo_ms << " ms\n";

    EXPECT_EQ(server.connection_count(), static_cast<size_t>(kConns));
    EXPECT_EQ(client.connection_count(), static_cast<size_t>(kConns));

    client.stop();
    server.stop();
    EXPECT_TRUE(wait_for([&] { return collect.closed_.load() == kConns; }));
}

// ── cancel_dial: where a dial stops being this node's alone to end ───────────
//
// A racing dial has to be cancellable, but only for as long as it is still a dial.
// The line is Established, and it is not an arbitrary one: we dial, so we are the
// Noise XX initiator, and an initiator reaches Established while still composing
// the third message. An attempt still handshaking here has therefore not sent it
// and cannot exist at the far end — dropping it is invisible over there. One that
// has established is a link both ends can see, and killing it unilaterally is how
// two nodes end up each tearing down the other's choice (see node/dialer.h).

// A server that accepts and then says nothing at all: the TCP connection comes up,
// the Noise handshake cannot. That is what pins the attempt in Handshaking for as
// long as the test needs, with no timing assumption at all.
TEST(ReactorTest, CancelDialDropsAnAttemptThatIsStillOnlyAnAttempt) {
    const auto loop = librats_test::make_loop();   // nobody runs it, so nobody accepts
    const auto silent_server = librats_test::loopback_listener(*loop);
    const uint16_t port = librats_test::port_of(silent_server);

    Identity cid = Identity::generate();
    NoiseSecurity csec(cid);
    CollectDelegate collect;
    Reactor client(0, collect, csec);
    ASSERT_OK(client.start());

    const ConnId id = client.connect("127.0.0.1", port);
    ASSERT_NE(id, kInvalidConnId);
    ASSERT_TRUE(wait_for([&] { return client.connection_count() == 1; }))
        << "the attempt never started";

    client.cancel_dial(id, CloseReason::DialSuperseded);

    ASSERT_TRUE(wait_for([&] { return collect.closed_.load() == 1; }, 5s))
        << "a cancelled attempt outlived its race";
    EXPECT_EQ(collect.established_.load(), 0);
    EXPECT_EQ(client.connection_count(), 0u);

    client.stop();
}

// The other half of the same rule, and the one this exists for: an attempt that
// won its own handshake before the cancellation reached it is no longer a dial,
// and cancel_dial() must leave it completely alone — still established, still
// carrying traffic. Deciding its fate is PeerTable::add's job, from a rule the far
// end applies to the same pair and reaches the same answer on.
TEST(ReactorTest, CancelDialSparesAnAttemptThatAlreadyEstablished) {
    Identity sid = Identity::generate(), cid = Identity::generate();
    NoiseSecurity ssec(sid), csec(cid);

    EchoDelegate echo;
    Reactor server(0, echo, ssec);
    const uint16_t port = serve(server);

    CollectDelegate collect;
    Reactor client(1, collect, csec);
    ASSERT_OK(client.start());

    const ConnId id = client.connect("127.0.0.1", port);
    ASSERT_NE(id, kInvalidConnId);
    ASSERT_TRUE(wait_for([&] { return collect.established_.load() == 1; }))
        << "client never established";

    client.cancel_dial(id, CloseReason::DialSuperseded);

    // Not merely "still in the map": the link has to still work, because the peer
    // table may well decide this is the one to keep.
    const std::string msg = "spared";
    client.execute([&, id] { if (auto* c = client.find(id)) c->send(0, ByteView(msg)); });
    ASSERT_TRUE(wait_for([&] { return collect.frames_.load() >= 1; }, 5s))
        << "the spared connection stopped carrying traffic";
    EXPECT_EQ(collect.closed_.load(), 0) << "an established link was torn down by the dial race";
    EXPECT_EQ(client.connection_count(), 1u);

    // close() is unconditional, and stays that way — sparing is cancel_dial's rule,
    // not a property of the connection.
    client.close(id, CloseReason::LocalClose);
    EXPECT_TRUE(wait_for([&] { return collect.closed_.load() == 1; }, 5s))
        << "close() no longer closes an established connection";

    client.stop();
    server.stop();
}

// A stopped reactor can be started again. Its sockets were for one run: a node whose UDP port is
// taken by the next start runs on TCP alone, and must then not offer datagram dials it cannot carry.
TEST(ReactorTest, StopClosesItsSockets) {
    Identity id = Identity::generate();
    PlaintextSecurity sec(id);
    CollectDelegate collect;
    Reactor reactor(0, collect, sec);
    const uint16_t port = [&] {
        EXPECT_OK(reactor.open());
        auto udp = librats_test::loopback_udp(reactor.loop());
        const uint16_t bound = librats_test::port_of(udp);
        reactor.listen_udp(std::move(udp), AddressFamily::IPv4);
        return bound;
    }();
    ASSERT_TRUE(reactor.has_udp());
    ASSERT_OK(reactor.start());
    reactor.stop();

    EXPECT_FALSE(reactor.has_udp());
    EXPECT_EQ(reactor.connect("127.0.0.1", 9, TransportKind::Udp), kInvalidConnId);
    const auto loop = librats_test::make_loop();
    EXPECT_OK(degitx::net::UdpSocket::bind(*loop, librats_test::loopback(port)));

    ASSERT_OK(reactor.start());
    EXPECT_FALSE(reactor.has_udp());
    reactor.stop();
}

// The same for a reactor that was given sockets and never ran: a start that failed elsewhere.
TEST(ReactorTest, StopClosesSocketsThatWereNeverServed) {
    Identity id = Identity::generate();
    PlaintextSecurity sec(id);
    CollectDelegate collect;
    Reactor reactor(0, collect, sec);
    ASSERT_OK(reactor.open());
    auto listener = librats_test::loopback_listener(reactor.loop());
    const uint16_t port = librats_test::port_of(listener);
    reactor.listen(std::move(listener));
    reactor.listen_udp(librats_test::loopback_udp(reactor.loop()), AddressFamily::IPv4);
    reactor.stop();

    EXPECT_FALSE(reactor.has_udp());
    const auto loop = librats_test::make_loop();
    EXPECT_OK(degitx::net::TcpListener::listen(*loop, librats_test::loopback(port)));
}

// Connections that are still open when the reactor stops are closed and reported, and the next run
// starts without them.
TEST(ReactorTest, StopsWithConnectionsOpenAndServesTheNextRun) {
    Identity sid = Identity::generate(), cid = Identity::generate();
    PlaintextSecurity ssec(sid), csec(cid);
    EchoDelegate echo;
    Reactor server(0, echo, ssec);
    CollectDelegate collect;
    Reactor client(1, collect, csec);
    for (int run = 1; run <= 3; ++run) {
        const uint16_t port = serve(server);
        ASSERT_OK(client.start());
        client.connect("127.0.0.1", port);
        ASSERT_TRUE(wait_for([&] { return collect.established_ == run && echo.established_ == run; }));
        client.stop();
        EXPECT_EQ(client.connection_count(), 0u);
        EXPECT_EQ(collect.closed_, run);
        server.stop();
        EXPECT_EQ(echo.closed_, run);
    }
}

TEST(ReactorTest, RunsWhatWasScheduledAndForgetsTheRestOnStop) {
    Identity id = Identity::generate();
    PlaintextSecurity sec(id);
    CollectDelegate collect;
    Reactor reactor(0, collect, sec);
    ASSERT_OK(reactor.start());

    std::atomic<int> ran{0};
    auto late = std::make_shared<int>(0);
    reactor.post([&, late] {
        reactor.schedule(0ms, [&] {
            EXPECT_TRUE(reactor.on_reactor_thread());
            ++ran;
            reactor.schedule(1ms, [&] { ++ran; });   // from inside one
        });
        reactor.schedule(1h, [late] { ++*late; });
    });
    ASSERT_TRUE(wait_for([&] { return ran == 2; }));
    EXPECT_FALSE(reactor.on_reactor_thread());
    reactor.stop();
    EXPECT_EQ(late.use_count(), 1) << "a scheduled task outlived the run";
    EXPECT_EQ(*late, 0);
}

// ── Dialing by name ─────────────────────────────────────────────────────────
//
// The system's resolver blocks, for seconds when its server does not answer, and it used to be
// asked on the reactor's thread: every connection stood still meanwhile.

namespace {

/// Every dial that ended without a connection.
class AbortDelegate : public CollectDelegate {
public:
    void on_dial_aborted(uint8_t, ConnId, const std::string&, uint16_t) override { aborted_++; }
    std::atomic<int> aborted_{0};
};

} // namespace

TEST(ReactorTest, LooksNamesUpWhileTheReactorGoesOn) {
    Identity sid = Identity::generate(), cid = Identity::generate();
    PlaintextSecurity ssec(sid), csec(cid);
    EchoDelegate echo;
    Reactor server(0, echo, ssec);
    const uint16_t port = serve(server);

    // One resolver thread, and it is busy: what a name server that does not answer looks like.
    const auto resolver = degitx::async::ThreadPool::create({.workers = 1}).value();
    std::atomic<bool> answer{false};
    resolver->submit([&] { answer.wait(false); });

    AbortDelegate collect;
    Reactor client(1, collect, csec);
    ASSERT_OK(client.start(resolver.get()));
    client.connect("localhost", port);
    const ConnId called_off = client.connect("localhost", port);
    client.cancel_dial(called_off, CloseReason::DialSuperseded);
    client.connect("no.such.host.invalid", port);
    client.connect("127.0.0.1", port);
    ASSERT_TRUE(wait_for([&] { return collect.established_ == 1; }))
        << "a dial that needs no lookup waited for one that does";
    EXPECT_EQ(client.connection_count(), 1u);
    EXPECT_EQ(collect.aborted_, 0);

    answer = true;
    answer.notify_all();
    // The name led to ::1 first, where nobody listens, or to 127.0.0.1; either way it was dialed.
    ASSERT_TRUE(wait_for([&] { return collect.established_ + collect.closed_ == 2; }));
    ASSERT_TRUE(wait_for([&] { return collect.aborted_ == 1; })) << "an unknown name must end its dial";
    EXPECT_FALSE(wait_for([&] { return collect.established_ + collect.closed_ > 2; }, 100ms))
        << "a dial called off during the lookup went out all the same";

    client.stop();
    server.stop();
}

// Nobody hears of a lookup that ends after the reactor: it belonged to a run that is over.
TEST(ReactorTest, ALookupThatOutlivesTheRunLeadsNowhere) {
    Identity id = Identity::generate();
    PlaintextSecurity sec(id);
    AbortDelegate collect;
    Reactor reactor(0, collect, sec);
    std::atomic<bool> answer{false};
    auto resolver = degitx::async::ThreadPool::create({.workers = 1}).value();
    resolver->submit([&] { answer.wait(false); });
    ASSERT_OK(reactor.start(resolver.get()));
    reactor.connect("localhost", 9);
    reactor.stop();
    answer = true;
    answer.notify_all();
    resolver.reset();   // the lookup has ended and posted its answer

    ASSERT_OK(reactor.start());
    std::atomic<bool> ran{false};
    reactor.post([&] { ran = true; });   // behind that answer
    ASSERT_TRUE(wait_for([&] { return ran.load(); }));
    EXPECT_EQ(reactor.connection_count(), 0u);
    EXPECT_EQ(collect.aborted_, 0);
    reactor.stop();
}
