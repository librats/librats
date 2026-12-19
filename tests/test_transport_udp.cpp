// The datagram transport on real sockets: the mux (one socket shared by every
// peer, admission, stateless resets, the linger) driven by hand, and then whole
// nodes over UDP. A connection on its own, in virtual time, is
// test_udp_connection.cpp's.

#include <gtest/gtest.h>
#include "test_status.h"
#include "test_paths.h"

#include "librats/core/io_events.h"
#include "librats/core/socket.h"
#include "librats/node/node.h"
#include "librats/security/noise_security.h"
#include "librats/transport/udp_connection.h"
#include "librats/transport/udp_mux.h"
#include "librats/transport/udp_transport.h"
#include "librats/transport/udp_wire.h"
#include "test_address.h"
#include "test_loopback.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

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

NodeConfig base_config() {
    NodeConfig c;
    c.listen_port  = 0;
    c.bind_address = "127.0.0.1";
    c.security     = NodeConfig::Security::Noise;
    c.protocol = librats_test::test_protocol();
    return c;
}

// ── A mux driven by hand, on real sockets ───────────────────────────────────
//
// The test stands in for the reactor: it runs the loop a turn at a time, adopts
// what the mux accepts, and hands each transport the events the mux dispatches —
// exactly what Reactor::dispatch_link_events does with them.

/// What a Connection would be told, recorded.
class Sink final : public TransportSink {
public:
    void transport_connected() override { connected = true; }
    void transport_established(const PeerId& id) override { established = true; remote = id; }
    bool transport_frame(const Frame& f) override {
        frames.emplace_back(f.payload.begin(), f.payload.end());
        return true;
    }
    bool                     connected = false, established = false;
    PeerId                   remote;
    std::vector<std::string> frames;
};

/// One side's transports and their sinks.
struct Side {
    struct Held {
        std::unique_ptr<Transport> transport;
        std::unique_ptr<Sink>      sink;
        bool                       broken = false;
        CloseReason                reason = CloseReason::PeerClosed;
    };

    ConnId add(std::unique_ptr<Transport> t, bool inbound, ConnId as = kInvalidConnId) {
        const ConnId id = as != kInvalidConnId ? as : next_id++;
        Held h;
        h.transport = std::move(t);
        h.sink      = std::make_unique<Sink>();
        h.transport->attach(id, *h.sink);
        if (inbound && !h.transport->start()) { h.broken = true; h.reason = h.transport->error_reason(); }
        held.emplace(id, std::move(h));
        return id;
    }

    void dispatch(ConnId id, IoEvents events) {
        ++dispatches;
        auto it = held.find(id);
        if (it == held.end() || it->second.broken) return;
        Held& h = it->second;
        bool ok = true;
        if (events.error()) ok = h.transport->on_error();
        else {
            if (ok && events.readable())  ok = h.transport->on_readable();
            if (ok && events.writable()) ok = h.transport->on_writable();
        }
        if (!ok) { h.broken = true; h.reason = h.transport->error_reason(); }
    }

    Held* only() { return held.size() == 1 ? &held.begin()->second : nullptr; }

    std::map<ConnId, Held> held;
    ConnId                 next_id    = 1;
    size_t                 dispatches = 0;
};

class MuxHost final : public UdpMuxDelegate {
public:
    ConnId adopt_inbound(std::unique_ptr<Transport> transport) override {
        // Refusing destroys the transport, which releases the connection the mux
        // just made — the path where a leak or a use-after-free would hide.
        if (refuse) { ++refused; return kInvalidConnId; }
        ++adopted;
        return side.add(std::move(transport), /*inbound=*/true);
    }
    bool admit_inbound() override { return admit; }
    bool adopt_relayed(ConnId id, std::unique_ptr<Transport> transport) override {
        side.add(std::move(transport), /*inbound=*/true, id);
        return true;
    }
    void dispatch_link_events(ConnId id, IoEvents events) override { side.dispatch(id, events); }

    Side side;
    int  adopted = 0;
    int  refused = 0;
    bool refuse  = false;   ///< refuse at adoption, after the handshake reply
    bool admit   = true;    ///< false: refuse before it
};

/// A SecurityProvider that counts the handshakes it is asked to start: what an
/// Initial costs a responder in DH work.
class CountingSecurity final : public SecurityProvider {
public:
    explicit CountingSecurity(const Identity& id) : inner_(id) {}
    std::unique_ptr<Handshaker> create(ConnRole role) override {
        ++created;
        return inner_.create(role);
    }
    const PeerId& local_id() const override { return inner_.local_id(); }
    int created = 0;

private:
    NoiseSecurity inner_;
};

socket_t loopback_socket(uint16_t port = 0) {
    socket_t s = create_udp_socket(port, "127.0.0.1", AddressFamily::IPv4);
    EXPECT_TRUE(is_valid_socket(s));
    set_socket_nonblocking(s);
    return s;
}

/// A mux served by `loop`, on a loopback socket whose address is `at`.
std::unique_ptr<UdpMux> make_mux(degitx::async::EventLoop& loop, MuxHost& host,
                                 SecurityProvider& security, Address& at,
                                 const UdpMuxLimits& limits = {}, uint16_t port = 0) {
    auto socket = librats_test::loopback_udp(loop, port, {.offload = true});
    at = socket.local_address().value();
    auto mux = std::make_unique<UdpMux>(std::move(socket), AddressFamily::IPv4, host, security, limits);
    EXPECT_OK(mux->watch());
    return mux;
}

/// What a reactor's loop does in a turn: waits for something, and sends what it led to.
bool run_turn(degitx::async::EventLoop& loop, std::initializer_list<UdpMux*> muxes) {
    for (UdpMux* mux : muxes)
        if (mux) mux->flush_output();   // what the test itself staged
    const auto ran = loop.run_once(1ms);
    EXPECT_OK(ran);
    for (UdpMux* mux : muxes)
        if (mux) mux->flush_output();
    return ran.has_value();
}

/// Two muxes on two loopback sockets. Transports go before muxes, as in the
/// Reactor: each tells its mux on destruction that its connection may go.
struct MuxPair {
    explicit MuxPair(UdpMuxLimits b_limits = {})
        : id_a(Identity::generate()), id_b(Identity::generate()), sec_a(id_a), sec_b(id_b) {
        init_socket_library();
        a = make_mux(*loop, host_a, sec_a, addr_a);
        b = make_mux(*loop, host_b, sec_b, addr_b, b_limits);
    }

    ~MuxPair() {
        host_a.side.held.clear();
        host_b.side.held.clear();
        a.reset();
        b.reset();
    }

    template <typename Pred>
    bool pump_until(Pred pred, std::chrono::milliseconds timeout = 10s) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        for (;;) {
            if (pred()) return true;
            if (std::chrono::steady_clock::now() >= deadline) return false;
            if (!run_turn(*loop, {a.get(), b.get()})) return false;
        }
    }

    /// Dial B from A; the id of the dialing transport on A's side.
    ConnId dial() {
        auto t = a->connect(addr_b);
        return t ? host_a.side.add(std::move(t), /*inbound=*/false) : kInvalidConnId;
    }

    Side::Held& out(ConnId id) { return host_a.side.held.at(id); }
    UdpConnection& conn_of(Side::Held& h) { return static_cast<UdpTransport&>(*h.transport).connection(); }

    bool connect(ConnId& id) {
        id = dial();
        return id != kInvalidConnId && pump_until([&] {
            return out(id).sink->established && host_b.side.only() && host_b.side.only()->sink->established;
        });
    }

    Identity      id_a, id_b;
    NoiseSecurity sec_a, sec_b;
    MuxHost       host_a, host_b;
    std::unique_ptr<degitx::async::EventLoop> loop = librats_test::make_loop();
    std::unique_ptr<UdpMux> a, b;
    Address       addr_a, addr_b;
};

/// The relay protocol's side of a forwarded circuit, as far as the mux can see it:
/// what a ForwardedCircuit tells when it ends.
class RecordingCarrier final : public CircuitCarrier {
public:
    bool circuit_send_data(uint32_t, const ByteView*, size_t) override { return true; }
    void circuit_send_credit(uint32_t, uint32_t) override {}
    void circuit_send_close(uint32_t circuit, CloseReason) override { closed.push_back(circuit); }
    void circuit_released(uint32_t circuit) override { released.push_back(circuit); }

    std::vector<uint32_t> closed, released;
};

/// Three muxes: two ends and a relay between them that forwards their packets.
struct RelayedTrio {
    static constexpr udp::Cid kCid = 0x5eed0000c0de0000ull;

    RelayedTrio()
        : id_a(Identity::generate()), id_r(Identity::generate()), id_b(Identity::generate()),
          sec_a(id_a), sec_r(id_r), sec_b(id_b),
          carrier(std::make_shared<RecordingCarrier>()) {
        init_socket_library();
        a = make_mux(*loop, host_a, sec_a, addr_a);
        r = make_mux(*loop, host_r, sec_r, addr_r);
        b = make_mux(*loop, host_b, sec_b, addr_b);
    }

    ~RelayedTrio() {
        // Transports before muxes, the relay's own legs included.
        host_a.side.held.clear();
        host_r.side.held.clear();
        host_b.side.held.clear();
        a.reset();
        r.reset();
        b.reset();
    }

    template <typename Pred>
    bool pump_until(Pred pred, std::chrono::milliseconds timeout = 10s) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        for (;;) {
            if (pred()) return true;
            if (std::chrono::steady_clock::now() >= deadline) return false;
            if (!run_turn(*loop, {a.get(), r.get(), b.get()})) return false;
        }
    }

    /// Set the circuit up as the relay protocol would — the relay first, then the
    /// target, then the dial — and run it to established. A's side id on success.
    ConnId connect() {
        if (!r->forward(kCid, addr_a, addr_b, bytes)) return kInvalidConnId;
        if (!b->expect_relayed(kCid, addr_r, kExpectedId, ForwardedCircuit(carrier, 2)))
            return kInvalidConnId;
        auto t = a->connect_relayed(addr_r, kCid, ForwardedCircuit(carrier, 1));
        if (!t) return kInvalidConnId;
        const ConnId id = host_a.side.add(std::move(t), /*inbound=*/false);
        const bool up = pump_until([&] {
            auto in = host_b.side.held.find(kExpectedId);
            return host_a.side.held.at(id).sink->established && in != host_b.side.held.end() &&
                   in->second.sink->established;
        });
        return up ? id : kInvalidConnId;
    }

    static constexpr ConnId kExpectedId = 77;

    Identity      id_a, id_r, id_b;
    NoiseSecurity sec_a, sec_r, sec_b;
    MuxHost       host_a, host_r, host_b;
    std::unique_ptr<degitx::async::EventLoop> loop = librats_test::make_loop();
    std::unique_ptr<UdpMux> a, r, b;
    Address       addr_a, addr_r, addr_b;
    std::shared_ptr<RecordingCarrier>      carrier;
    std::shared_ptr<std::atomic<uint64_t>> bytes = std::make_shared<std::atomic<uint64_t>>(0);
};

/// A Noise first message, as a dialer would put it in an Initial.
Bytes noise_opening(SecurityProvider& security) {
    Bytes out;
    security.create(ConnRole::Outbound)->start(out);
    return out;
}

/// Read one datagram from a raw socket, waiting briefly.
bool read_datagram(socket_t sock, Bytes& out, std::chrono::milliseconds timeout = 2s) {
    uint8_t buf[2048];
    Address from;
    return wait_for([&] {
        const auto n = recv_udp_from(sock, buf, sizeof(buf), from);
        if (n < 0) return false;
        out.assign(buf, buf + n);
        return true;
    }, timeout);
}

} // namespace

TEST(UdpMuxTest, DialsAndCarriesMessagesOverTheSharedSocket) {
    MuxPair net;
    ConnId id = kInvalidConnId;
    ASSERT_TRUE(net.connect(id));
    EXPECT_EQ(net.out(id).sink->remote, net.id_b.id);
    Side::Held& in = *net.host_b.side.only();
    EXPECT_EQ(in.sink->remote, net.id_a.id);

    // The ids come in a pair, from the dialer's one random number.
    UdpConnection& a = net.conn_of(net.out(id));
    UdpConnection& b = net.conn_of(in);
    EXPECT_EQ(a.local_cid() % 2, 0u);
    EXPECT_EQ(b.local_cid(), udp::paired_cid(a.local_cid()));

    ASSERT_TRUE(net.out(id).transport->send(FrameHeader{MessageType::App, 0, 1}, ByteView(std::string("dialer speaking")), {}));
    ASSERT_TRUE(net.out(id).transport->flush());
    ASSERT_TRUE(in.transport->send(FrameHeader{MessageType::App, 0, 1}, ByteView(std::string("and the other end")), {}));
    ASSERT_TRUE(in.transport->flush());
    EXPECT_TRUE(net.pump_until([&] { return in.sink->frames.size() == 1 && net.out(id).sink->frames.size() == 1; }));
    EXPECT_EQ(in.sink->frames[0], "dialer speaking");
    EXPECT_EQ(net.out(id).sink->frames[0], "and the other end");
}

// Adoption may be refused (the node is at capacity). Nothing may be left behind,
// and the dialer has to be told rather than repeating itself into a void.
TEST(UdpMuxTest, ARefusedDialLeavesNothingBehindAndIsTold) {
    MuxPair net;
    net.host_b.refuse = true;
    const ConnId id = net.dial();
    ASSERT_TRUE(net.pump_until([&] { return net.host_b.refused >= 1; }));
    EXPECT_EQ(net.b->stream_count(), 0u) << "a refused connection was kept";
    ASSERT_TRUE(net.pump_until([&] { return net.out(id).broken; }, 2s)) << "the dialer was never told";
    EXPECT_EQ(net.out(id).reason, CloseReason::PeerReset);
}

// TCP gets this from the kernel, which keeps retransmitting after close(). Here
// it is the mux's job: a last message written just before the transport goes
// still arrives, and the connection is then reclaimed.
TEST(UdpMuxTest, LingersLongEnoughToDeliverTheLastMessage) {
    MuxPair net;
    ConnId id = kInvalidConnId;
    ASSERT_TRUE(net.connect(id));
    Side::Held& in = *net.host_b.side.only();

    const std::string farewell(40000, 'f');
    ASSERT_TRUE(net.out(id).transport->send(FrameHeader{MessageType::App, 0, 1}, ByteView(farewell), {}));
    net.out(id).transport->close(CloseReason::LocalClose);
    net.host_a.side.held.erase(id);   // gone before a byte is acknowledged
    EXPECT_EQ(net.a->stream_count(), 1u) << "the connection was dropped with data still owed";

    ASSERT_TRUE(net.pump_until([&] { return in.sink->frames.size() == 1; })) << "the last message was lost";
    EXPECT_EQ(in.sink->frames[0], farewell);
    EXPECT_TRUE(net.pump_until([&] { return net.a->stream_count() == 0; })) << "never reclaimed";
    EXPECT_TRUE(net.pump_until([&] { return in.broken; }));
    EXPECT_EQ(in.reason, CloseReason::PeerClosed) << "the goodbye did not follow the data";
}

// ── Admission: what an unproven dial may cost ───────────────────────────────
//
// A TCP listener is protected by arithmetic it never has to write: no forged
// source address can make the kernel hand out a file descriptor, because the
// three-way handshake has to complete first. A datagram listener has neither, so
// without these an Initial from an address that does not exist buys a connection
// and a half-built Noise handshake.

TEST(UdpMuxTest, AnUnprovenDialCostsTheResponderNothingUntilItBringsTheToken) {
    UdpMuxLimits validate_everything;
    validate_everything.validate_above = 0;
    MuxPair net(validate_everything);
    socket_t probe = loopback_socket();

    const udp::Cid cid = 0x0BADC0DE00;
    const Bytes opening = noise_opening(net.sec_a);
    uint8_t buf[udp::kMaxDatagram];
    size_t n = udp::encode_initial(buf, udp::paired_cid(cid), cid, ByteView{}, ByteView(opening));
    ASSERT_GT(send_udp_to(probe, buf, n, net.addr_b, AddressFamily::IPv4), 0);

    Bytes reply;
    ASSERT_TRUE(wait_for([&] { net.b->on_readable(); return read_datagram(probe, reply, 1ms); }));
    EXPECT_EQ(net.b->stream_count(), 0u) << "an unproven dial created a connection";
    EXPECT_EQ(net.host_b.adopted, 0);
    udp::LongPacket retry;
    ASSERT_TRUE(udp::decode_long(reply.data(), reply.size(), retry));
    ASSERT_EQ(retry.type, udp::LongType::Retry);
    EXPECT_EQ(retry.dcid, cid);
    const Bytes token(retry.token.begin(), retry.token.end());

    // A token that was not issued buys nothing either.
    Bytes forged = token;
    forged[0] ^= 1;
    n = udp::encode_initial(buf, udp::paired_cid(cid), cid, ByteView(forged), ByteView(opening));
    ASSERT_GT(send_udp_to(probe, buf, n, net.addr_b, AddressFamily::IPv4), 0);
    ASSERT_TRUE(wait_for([&] { net.b->on_readable(); return read_datagram(probe, reply, 1ms); }));
    EXPECT_EQ(net.b->stream_count(), 0u);

    // The real one does.
    n = udp::encode_initial(buf, udp::paired_cid(cid), cid, ByteView(token), ByteView(opening));
    ASSERT_GT(send_udp_to(probe, buf, n, net.addr_b, AddressFamily::IPv4), 0);
    ASSERT_TRUE(wait_for([&] { net.b->on_readable(); return net.host_b.adopted == 1; }));
    close_socket(probe);
}

// A node at its peer limit refuses a dial before computing the Noise reply. Asked
// only at adoption, every forged Initial would cost a DH and leave nothing behind
// — so nothing would ever count towards validate_above either.
TEST(UdpMuxTest, ADialTheNodeWouldNotAdoptCostsNoHandshake) {
    init_socket_library();
    const Identity id_a = Identity::generate();
    const Identity id_b = Identity::generate();
    NoiseSecurity    sec_a(id_a);
    CountingSecurity sec_b(id_b);
    MuxHost host_b;
    host_b.admit = false;
    const auto loop = librats_test::make_loop();
    Address addr_b;
    auto b = make_mux(*loop, host_b, sec_b, addr_b);
    socket_t probe = loopback_socket();

    const udp::Cid cid = 0x5EED00;
    const Bytes opening = noise_opening(sec_a);
    uint8_t buf[udp::kMaxDatagram];
    const size_t n = udp::encode_initial(buf, udp::paired_cid(cid), cid, ByteView{}, ByteView(opening));
    ASSERT_GT(send_udp_to(probe, buf, n, addr_b, AddressFamily::IPv4), 0);

    Bytes reply;
    ASSERT_TRUE(wait_for([&] { b->on_readable(); return read_datagram(probe, reply, 1ms); }));
    udp::LongPacket close;
    ASSERT_TRUE(udp::decode_long(reply.data(), reply.size(), close));
    EXPECT_EQ(close.type, udp::LongType::Close) << "the dialer was not told";
    EXPECT_EQ(sec_b.created, 0) << "a handshake was started for a dial that was going to be refused";
    EXPECT_EQ(host_b.adopted + host_b.refused, 0);
    EXPECT_EQ(b->stream_count(), 0u);

    b.reset();
    close_socket(probe);
}

TEST(UdpMuxTest, AFloodOfUnprovenDialsCannotGrowPastTheThreshold) {
    UdpMuxLimits limits;
    limits.validate_above = 4;
    MuxPair net(limits);
    socket_t probe = loopback_socket();
    const Bytes opening = noise_opening(net.sec_a);
    for (udp::Cid i = 0; i < 50; ++i) {
        uint8_t buf[udp::kMaxDatagram];
        const udp::Cid cid = 0x7000 + 2 * i;
        const size_t n = udp::encode_initial(buf, udp::paired_cid(cid), cid, ByteView{}, ByteView(opening));
        send_udp_to(probe, buf, n, net.addr_b, AddressFamily::IPv4);
    }
    wait_for([&] { net.b->on_readable(); return false; }, 300ms);
    EXPECT_EQ(net.b->stream_count(), 4u) << "unproven state grew past validate_above";
    close_socket(probe);
}

TEST(UdpMuxTest, ValidationIsInvisibleToARealDial) {
    UdpMuxLimits validate_everything;
    validate_everything.validate_above = 0;
    MuxPair net(validate_everything);
    ConnId id = kInvalidConnId;
    ASSERT_TRUE(net.connect(id)) << "a dialer that answers the Retry did not get through";
}

TEST(UdpMuxTest, RefusesDialsAtTheCeiling) {
    UdpMuxLimits one;
    one.max_streams = 1;
    MuxPair net(one);
    ConnId first = kInvalidConnId;
    ASSERT_TRUE(net.connect(first));
    const ConnId second = net.dial();
    ASSERT_TRUE(net.pump_until([&] { return net.out(second).broken; }, 3s));
    EXPECT_EQ(net.out(second).reason, CloseReason::PeerReset);
    EXPECT_EQ(net.b->stream_count(), 1u);
}

// Every reply to traffic no connection owns is budgeted, so the socket cannot be
// turned into a reflector.
TEST(UdpMuxTest, RepliesToStrangersAreCapped) {
    MuxPair net;
    socket_t probe = loopback_socket();
    for (int i = 0; i < 400; ++i) {
        uint8_t junk[200];
        std::memset(junk, i, sizeof(junk));
        junk[0] = 0x40;   // shaped like a short packet for an id nobody has
        send_udp_to(probe, junk, sizeof(junk), net.addr_b, AddressFamily::IPv4);
    }
    wait_for([&] { net.b->on_readable(); return false; }, 100ms);
    size_t replies = 0;
    Bytes  reply;
    while (read_datagram(probe, reply, 50ms)) {
        ++replies;
        EXPECT_LT(reply.size(), 200u) << "a reset as large as what provoked it";
    }
    EXPECT_GT(replies, 0u);
    EXPECT_LE(replies, static_cast<size_t>(UdpMux::kMaxUnsolicitedReplies) * 6);
    close_socket(probe);
}

TEST(UdpMuxTest, AMuxWithNoConnectionsAsksForNoWakeups) {
    MuxPair net;
    EXPECT_FALSE(net.a->next_deadline());
    ConnId id = kInvalidConnId;
    ASSERT_TRUE(net.connect(id));
    // Long enough for the slots the handshake's timers left behind to surface:
    // the heap deletes lazily, and each costs one early, empty wake-up.
    net.pump_until([&] { return false; }, 1500ms);
    // Connected and idle: woken for the keep-alive, not every few milliseconds.
    const auto next = net.a->next_deadline();
    ASSERT_TRUE(next);
    EXPECT_GT(*next - std::chrono::steady_clock::now(), 5s);
}

// The relay in the middle forwards a connection it is no party to: the two ends
// authenticate each other, both see the other as relayed and never as the
// relay's address, and the relay counts the bytes, holds no connection of its
// own and opens none.
TEST(UdpMuxTest, ARelayForwardsTheConnectionItsTwoEndsRun) {
    RelayedTrio net;
    const ConnId id = net.connect();
    ASSERT_NE(id, kInvalidConnId) << "the relayed connection never came up";

    Side::Held& out = net.host_a.side.held.at(id);
    Side::Held& in  = net.host_b.side.held.at(RelayedTrio::kExpectedId);
    EXPECT_EQ(out.sink->remote, net.id_b.id);
    EXPECT_EQ(in.sink->remote, net.id_a.id);
    for (Side::Held* end : {&out, &in}) {
        EXPECT_EQ(end->transport->kind(), TransportKind::Relay);
        EXPECT_FALSE(end->transport->remote_endpoint().has_value());
    }
    EXPECT_EQ(net.r->stream_count(), 0u);
    EXPECT_EQ(net.host_r.adopted, 0);

    ASSERT_TRUE(out.transport->send(FrameHeader{MessageType::App, 0, 1}, ByteView(std::string("over the relay")), {}));
    ASSERT_TRUE(out.transport->flush());
    ASSERT_TRUE(in.transport->send(FrameHeader{MessageType::App, 0, 1}, ByteView(std::string("and back")), {}));
    ASSERT_TRUE(in.transport->flush());
    ASSERT_TRUE(net.pump_until([&] { return in.sink->frames.size() == 1 && out.sink->frames.size() == 1; }));
    EXPECT_EQ(in.sink->frames[0], "over the relay");
    EXPECT_EQ(out.sink->frames[0], "and back");
    EXPECT_GT(net.bytes->load(), udp::kMaxDatagram) << "the Initial and more";
    EXPECT_TRUE(net.carrier->released.empty()) << "nothing has ended yet";
}

// The relay passes on a datagram only from the address the circuit was set up
// with. Anyone else who learns the id must not be able to send through it.
TEST(UdpMuxTest, ARelayForwardsNothingFromAnotherAddress) {
    RelayedTrio net;
    ASSERT_TRUE(net.r->forward(RelayedTrio::kCid, net.addr_a, net.addr_b, net.bytes));

    uint8_t packet[64] = {};
    packet[0] = 0x40;                              // a short header
    for (int i = 0; i < 8; ++i)                    // to B's half of the pair
        packet[1 + i] = static_cast<uint8_t>(udp::paired_cid(RelayedTrio::kCid) >> (56 - 8 * i));

    socket_t stranger = loopback_socket();
    ASSERT_GT(send_udp_to(stranger, packet, sizeof(packet), net.addr_r, AddressFamily::IPv4), 0);
    net.pump_until([] { return false; }, 100ms);
    EXPECT_EQ(net.bytes->load(), 0u) << "the relay passed on a stranger's datagram";
    close_socket(stranger);

    // The same datagram from the address the circuit names goes through.
    net.a->send_foreign(net.addr_r, ByteView(packet, sizeof(packet)));
    EXPECT_TRUE(net.pump_until([&] { return net.bytes->load() == sizeof(packet); }, 2s));
}

// A forward held to a rate behaves as a bottleneck link would: a burst up to the
// bucket's depth passes at once, then datagrams leave at the rate from a short
// queue, and only what the queue cannot hold is dropped.
TEST(UdpMuxTest, ARateHeldForwardQueuesThenDropsLikeABottleneck) {
    RelayedTrio net;
    socket_t sink = loopback_socket();   // the responder's end: reads nothing, answers nothing
    const Address sink_addr = make_address("127.0.0.1", static_cast<uint16_t>(get_bound_port(sink)));

    constexpr uint64_t kRate  = 100 * 1000;   // bytes a second
    constexpr uint64_t kBurst = 10 * 1000;
    ASSERT_TRUE(net.r->forward(RelayedTrio::kCid, net.addr_a, sink_addr, net.bytes, kRate, kBurst));

    uint8_t packet[1000] = {};
    packet[0] = 0x40;
    for (int i = 0; i < 8; ++i)
        packet[1 + i] = static_cast<uint8_t>(udp::paired_cid(RelayedTrio::kCid) >> (56 - 8 * i));
    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < 100; ++i)
        net.a->send_foreign(net.addr_r, ByteView(packet, sizeof(packet)));

    // The burst at once, and not much more.
    net.pump_until([&] { return net.bytes->load() >= kBurst; }, 1s);
    EXPECT_GE(net.bytes->load(), kBurst);
    EXPECT_LE(net.bytes->load(), kBurst + 5 * sizeof(packet));

    // Then the queue, at the rate: what it holds (UdpMux::kMinShaperQueue here)
    // comes out over the time the rate takes, and the rest was dropped.
    const uint64_t queued = UdpMux::kMinShaperQueue / sizeof(packet) * sizeof(packet);
    ASSERT_TRUE(net.pump_until([&] { return net.bytes->load() >= kBurst + queued; }, 3s))
        << net.bytes->load() << " bytes passed on";
    const double took = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    EXPECT_GE(took, 0.8 * static_cast<double>(queued) / kRate) << "the queue left faster than the rate";
    net.pump_until([] { return false; }, 300ms);
    EXPECT_EQ(net.bytes->load(), kBurst + queued) << "more than the burst and the queue got through";
    close_socket(sink);
}

// No burst at all is still a rate: one datagram at a time, not none.
TEST(UdpMuxTest, ARateWithNoBurstStillLetsDatagramsThrough) {
    RelayedTrio net;
    socket_t sink = loopback_socket();
    const Address sink_addr = make_address("127.0.0.1", static_cast<uint16_t>(get_bound_port(sink)));
    ASSERT_TRUE(net.r->forward(RelayedTrio::kCid, net.addr_a, sink_addr, net.bytes, 100 * 1000, 0));

    uint8_t packet[1000] = {};
    packet[0] = 0x40;
    for (int i = 0; i < 8; ++i)
        packet[1 + i] = static_cast<uint8_t>(udp::paired_cid(RelayedTrio::kCid) >> (56 - 8 * i));
    for (int i = 0; i < 5; ++i)
        net.a->send_foreign(net.addr_r, ByteView(packet, sizeof(packet)));
    EXPECT_TRUE(net.pump_until([&] { return net.bytes->load() == 5 * sizeof(packet); }, 2s))
        << net.bytes->load() << " bytes passed on";
    close_socket(sink);
}

// Whichever way a relayed connection ends, the circuit it was ends with it — the
// relay protocol hears exactly once, from both ends.
TEST(UdpMuxTest, ARelayedConnectionThatEndsEndsItsCircuit) {
    RelayedTrio net;
    const ConnId id = net.connect();
    ASSERT_NE(id, kInvalidConnId);

    // The dialer's transport goes, and its connection says goodbye on the way out;
    // the responder's ends on hearing it, and goes as its owner drops it.
    net.host_a.side.held.erase(id);
    ASSERT_TRUE(net.pump_until([&] { return net.host_b.side.held.at(RelayedTrio::kExpectedId).broken; }));
    EXPECT_EQ(net.host_b.side.held.at(RelayedTrio::kExpectedId).reason, CloseReason::PeerClosed);
    net.host_b.side.held.clear();

    ASSERT_TRUE(net.pump_until([&] { return net.carrier->released.size() == 2; }))
        << "released: " << net.carrier->released.size();
    EXPECT_EQ(net.carrier->closed, (std::vector<uint32_t>{1, 2}));
    EXPECT_EQ(net.carrier->released, (std::vector<uint32_t>{1, 2}));
}

/// A NAT in front of one socket, in user space: what the inside sends leaves for
/// `target` from the outside socket, and what `target` sends there goes back in.
/// rebind() is the NAT handing the inside a new mapping: another outside port,
/// the old one gone.
struct UserspaceNat {
    explicit UserspaceNat(const Address& outside_target) : target(outside_target) {
        inside  = loopback_socket();
        outside = loopback_socket();
        inside_addr = make_address("127.0.0.1", static_cast<uint16_t>(get_bound_port(inside)));
    }
    ~UserspaceNat() {
        close_socket(inside);
        close_socket(outside);
    }

    Address outside_addr() const { return make_address("127.0.0.1", static_cast<uint16_t>(get_bound_port(outside))); }

    void pump() {
        uint8_t buf[2048];
        Address from;
        std::ptrdiff_t n;
        while ((n = recv_udp_from(inside, buf, sizeof(buf), from)) >= 0) {
            client = from;
            send_udp_to(outside, buf, static_cast<size_t>(n), target, AddressFamily::IPv4);
        }
        while ((n = recv_udp_from(outside, buf, sizeof(buf), from)) >= 0)
            if (from == target && client.port != 0)
                send_udp_to(inside, buf, static_cast<size_t>(n), client, AddressFamily::IPv4);
    }

    void rebind() {
        close_socket(outside);
        outside = loopback_socket();
    }

    Address  target, inside_addr, client;
    socket_t inside = RATS_INVALID_SOCKET, outside = RATS_INVALID_SOCKET;
};

// A node that has forgotten a connection — restarted on the same port, say —
// answers its peer's next packet with a stateless reset, and the peer gives up at
// once instead of retransmitting for a minute. Only a node holding the key the
// reset token was made from can do that.
TEST(UdpMuxTest, ARestartedNodeResetsWhatItForgot) {
    UdpMuxLimits keyed;
    keyed.reset_key.fill(0x42);
    MuxPair net(keyed);
    UserspaceNat path(net.addr_b);
    const auto pump_until = [&](auto pred, std::chrono::milliseconds timeout = 10s) {
        return net.pump_until([&] { path.pump(); return pred(); }, timeout);
    };
    auto t = net.a->connect(path.inside_addr);
    ASSERT_TRUE(t);
    const ConnId id = net.host_a.side.add(std::move(t), /*inbound=*/false);
    ASSERT_TRUE(pump_until([&] {
        return net.out(id).sink->established && net.host_b.side.only() && net.host_b.side.only()->sink->established;
    }));
    pump_until([] { return false; }, 200ms);   // let the tokens cross

    // B goes away, and its goodbye is lost on the path.
    net.host_b.side.held.clear();
    net.b.reset();
    Bytes goodbye;
    EXPECT_TRUE(read_datagram(path.outside, goodbye));
    // ...and comes back on the same port, with the same key.
    net.b = make_mux(*net.loop, net.host_b, net.sec_b, net.addr_b, keyed, net.addr_b.port);

    ASSERT_TRUE(net.out(id).transport->send(FrameHeader{MessageType::App, 0, 1}, ByteView(std::string("still there?")), {}));
    ASSERT_TRUE(net.out(id).transport->flush());
    ASSERT_TRUE(pump_until([&] { return net.out(id).broken; }, 3s))
        << "the reset never reached the connection it was for";
    EXPECT_EQ(net.out(id).reason, CloseReason::PeerReset);
}

// The dialer's NAT gives it a new port in the middle of a relayed connection. Its
// leg to the relay follows it there (udp_connection.h, "Migration"), and so does
// the forward: the connection the two ends run through the relay never notices.
// The relayed packets come first, from where the forward does not pass anything
// on — the hint that has the leg ask whether the dialer is there now.
TEST(UdpMuxTest, AForwardFollowsAnEndWhoseNatGivesItANewPort) {
    RelayedTrio net;
    UserspaceNat nat(net.addr_r);
    const auto pump_until = [&](auto pred, std::chrono::milliseconds timeout = 10s) {
        return net.pump_until([&] { nat.pump(); return pred(); }, timeout);
    };

    // The legs: the dialer's through its NAT, the responder's straight.
    auto ta = net.a->connect(nat.inside_addr);
    auto tb = net.b->connect(net.addr_r);
    ASSERT_TRUE(ta && tb);
    const ConnId leg_a = net.host_a.side.add(std::move(ta), false);
    const ConnId leg_b = net.host_b.side.add(std::move(tb), false);
    ASSERT_TRUE(pump_until([&] {
        return net.host_a.side.held.at(leg_a).sink->established && net.host_b.side.held.at(leg_b).sink->established &&
               net.host_r.side.held.size() == 2;
    }));
    std::optional<UdpMux::ForwardEnd> at_a, at_b;
    for (const auto& [id, held] : net.host_r.side.held) {
        auto end = net.r->end_of(id);
        ASSERT_TRUE(end);
        (end->at == nat.outside_addr() ? at_a : at_b) = end;
    }
    ASSERT_TRUE(at_a && at_b);

    // The relayed connection, as the relay protocol sets it up.
    ASSERT_TRUE(net.r->forward(RelayedTrio::kCid, *at_a, *at_b, net.bytes));
    ASSERT_TRUE(net.b->expect_relayed(RelayedTrio::kCid, net.addr_r, RelayedTrio::kExpectedId,
                                      ForwardedCircuit(net.carrier, 2)));
    auto t = net.a->connect_relayed(nat.inside_addr, RelayedTrio::kCid, ForwardedCircuit(net.carrier, 1));
    ASSERT_TRUE(t);
    const ConnId id = net.host_a.side.add(std::move(t), false);
    ASSERT_TRUE(pump_until([&] {
        auto in = net.host_b.side.held.find(RelayedTrio::kExpectedId);
        return net.host_a.side.held.at(id).sink->established && in != net.host_b.side.held.end() &&
               in->second.sink->established;
    }));
    Side::Held& out = net.host_a.side.held.at(id);
    Side::Held& in  = net.host_b.side.held.at(RelayedTrio::kExpectedId);
    // The legs fall quiet, so nothing of their own shows the relay the new port.
    pump_until([] { return false; }, 300ms);

    nat.rebind();
    ASSERT_TRUE(out.transport->send(FrameHeader{MessageType::App, 0, 1}, ByteView(std::string("after the move")), {}));
    ASSERT_TRUE(out.transport->flush());
    // Well inside the leg's keep-alive, which would have moved it in the end too.
    ASSERT_TRUE(pump_until([&] { return in.sink->frames.size() == 1; }, 3s))
        << "the relay never followed the dialer to its new port";
    ASSERT_TRUE(in.transport->send(FrameHeader{MessageType::App, 0, 1}, ByteView(std::string("and back")), {}));
    ASSERT_TRUE(in.transport->flush());
    ASSERT_TRUE(pump_until([&] { return out.sink->frames.size() == 1; }));
    for (const auto& [rid, held] : net.host_r.side.held) {
        const auto end = net.r->end_of(rid);
        if (end && end->leg == at_a->leg) {
            EXPECT_EQ(end->at, nat.outside_addr()) << "the leg stayed at the old port";
        }
    }
    EXPECT_FALSE(out.broken);
    EXPECT_FALSE(in.broken);
}

// What one receive brings a connection is one burst, and its events coalesce:
// the transport is told once per batch, not once per datagram.
TEST(UdpMuxTest, ABurstIsDispatchedOncePerBatchRatherThanPerDatagram) {
    MuxPair net;
    ConnId id = kInvalidConnId;
    ASSERT_TRUE(net.connect(id));
    Side::Held& in = *net.host_b.side.only();
    for (int i = 0; i < 200; ++i)
        ASSERT_TRUE(net.out(id).transport->send(FrameHeader{MessageType::App, 0, 1}, ByteView(std::string(1000, 'm')), {}));
    ASSERT_TRUE(net.out(id).transport->flush());
    const size_t before = net.host_b.side.dispatches;
    ASSERT_TRUE(net.pump_until([&] { return in.sink->frames.size() == 200; }));
    EXPECT_LT(net.host_b.side.dispatches - before, 100u) << "one dispatch per datagram";
}

// ── End to end, through a Node ──────────────────────────────────────────────


// A NAT gives the client's socket a new port while it is connected. The node
// does not lose the peer — same connection, nothing disconnects — and identify,
// sent again by both ends when the server proves the move, tells the client
// where it is seen now: what a hole punch would have to aim at.
TEST(TransportUdpTest, APeerBehindANatThatRebindsStaysConnectedAndLearnsItsNewEndpoint) {
    Node server(base_config());
    std::atomic<int> heard{0};
    server.on("after", [&](Peer, ByteView) { ++heard; });
    ASSERT_OK(server.start());
    UserspaceNat nat(make_address("127.0.0.1", server.listen_port()));
    std::mutex nat_mutex;
    std::atomic<bool> running{true};
    std::thread pumping([&] {
        while (running) {
            {
                std::lock_guard<std::mutex> lock(nat_mutex);
                nat.pump();
            }
            std::this_thread::sleep_for(1ms);
        }
    });

    NodeConfig client_cfg = base_config();
    client_cfg.preferred_transport = TransportKind::Udp;
    Node client(client_cfg);
    std::atomic<int> lost{0};
    client.on_peer_disconnected([&](const PeerId&, CloseReason) { ++lost; });
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", nat.inside_addr.port);
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));
    const auto endpoints = [&] { return client.nat_status().external_udp_endpoints(); };
    Address before;
    {
        std::lock_guard<std::mutex> lock(nat_mutex);
        before = nat.outside_addr();
    }
    ASSERT_TRUE(wait_for([&] { auto e = endpoints(); return !e.empty() && e.front() == before; }, 5s));

    Address after;
    {
        std::lock_guard<std::mutex> lock(nat_mutex);
        nat.rebind();
        after = nat.outside_addr();
    }
    ASSERT_NE(after, before);
    const PeerId server_id = server.local_id();
    ASSERT_TRUE(client.send(server_id, "after", ByteView(std::string("from the new port"))));
    EXPECT_TRUE(wait_for([&] { return heard.load() == 1; }, 5s)) << "the server never followed the client";
    EXPECT_TRUE(wait_for([&] { auto e = endpoints(); return !e.empty() && e.front() == after; }, 5s))
        << "the client was never told where it is seen now";
    EXPECT_EQ(lost.load(), 0);
    EXPECT_EQ(client.peer_count(), 1u);

    client.stop();
    server.stop();
    running = false;
    pumping.join();
}

// ── Backpressure: an application can tell it is outrunning the link ─────────
//
// Without this the only thing that ever tells a sender it is going too fast is
// the disconnection — the send queue fills silently, crosses the high-water mark
// and the peer is dropped as a slow consumer, with nothing the application could
// have checked beforehand. So send() answers "is there room?" and, once there is
// again, on_peer_writable says so.
//
// The marks are driven from the config here rather than the default 8 MiB, which
// is what makes this deterministic instead of a race: send() weighs the queue
// *before* it flushes, so a single message larger than the low-water mark takes
// the queue over it on the spot, whatever the link does afterwards.
TEST(TransportUdpTest, AnApplicationThatHeedsBackpressureKeepsItsPeer) {
    NodeConfig server_cfg = base_config();
    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen = false;
    // A deliberately small queue: 256 KiB before the peer would be dropped as a
    // slow consumer, so 64 KiB before send() starts saying "no room". Moving four
    // megabytes through it is only possible if the signal works.
    client_cfg.send_queue_limit = 256 * 1024;

    Node server(server_cfg), client(client_cfg);
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    std::atomic<size_t> got{0};
    server.on("bulk", [&](Peer, ByteView payload) { got += payload.size(); });

    std::atomic<int> openings{0};
    client.on_peer_writable([&](const Peer&) { ++openings; });

    std::atomic<int> lost{0};
    client.on_peer_disconnected([&](const PeerId&, CloseReason) { ++lost; });

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));

    const PeerId peer = client.peers().front().id;
    EXPECT_TRUE(client.peer_writable(peer)) << "an idle peer reported no room";
    EXPECT_FALSE(client.peer_writable(PeerId{})) << "a peer that is not there has no room";

    // Offer far more than the queue can hold, but stop whenever told to and wait
    // for the opening. This is the whole contract, and it is what an application
    // could not do at all before: without the answer there is nothing to wait on
    // and the only outcome is the disconnection.
    constexpr size_t kChunk = 32 * 1024;
    constexpr size_t kTotal = 4 * 1024 * 1024;
    const std::string chunk(kChunk, 'b');

    int  seen   = 0;
    bool paused = false;
    for (size_t offered = 0; offered < kTotal; offered += kChunk) {
        if (!client.send(peer, "bulk", ByteView(chunk))) {
            paused = true;
            ASSERT_TRUE(wait_for([&] { return openings.load() > seen || lost.load() > 0; }))
                << "the queue filled and never reported draining — a sender doing "
                   "the right thing would wait forever";
            seen = openings.load();
        }
        ASSERT_EQ(lost.load(), 0) << "the peer was dropped despite the sender pausing "
                                     "every time it was asked to";
    }

    EXPECT_TRUE(paused) << "the queue never filled, so this proved nothing — raise "
                           "the offered volume or lower send_queue_limit";
    ASSERT_TRUE(wait_for([&] { return got.load() == kTotal; }, 30s))
        << "backpressure dropped data it should only have delayed (" << got.load()
        << " of " << kTotal << " B)";
    EXPECT_EQ(lost.load(), 0);

    client.stop();
    server.stop();
}

// Path samples reach the application: a handler sees every connected peer's
// estimate on a cadence, and path_stats() answers the same from any thread.
// Over UDP the figures are the stream's own; over TCP (Linux) the kernel's.
TEST(TransportUdpTest, PathSamplesReachTheApplication) {
    std::vector<TransportKind> wires{TransportKind::Udp};
#if defined(__linux__)
    wires.push_back(TransportKind::Tcp);
#endif
    for (const TransportKind wire : wires) {
        SCOPED_TRACE(to_string(wire));
        NodeConfig server_cfg = base_config();
        NodeConfig client_cfg = base_config();
        client_cfg.enable_listen       = false;
        client_cfg.preferred_transport = wire;
        client_cfg.transport_fallback_ms = 0;

        Node server(server_cfg), client(client_cfg);
        std::atomic<size_t> got{0};
        server.on("bulk", [&](Peer, ByteView payload) { got += payload.size(); });

        std::mutex           mu;
        std::vector<PathStats> samples;
        client.on_peer_path([&](const Peer&, const PathStats& st) {
            std::lock_guard<std::mutex> lock(mu);
            samples.push_back(st);
        });
        ASSERT_OK(server.start());
        ASSERT_OK(client.start());

        client.connect("127.0.0.1", server.listen_port());
        ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; }));
        const PeerInfo info = client.peers().front();
        ASSERT_EQ(info.transport, wire);

        const std::string chunk(64 * 1024, 'b');
        constexpr size_t  kTotal = 4 * 1024 * 1024;
        for (size_t sent = 0; sent < kTotal; sent += chunk.size()) {
            while (!client.peer_writable(info.id)) std::this_thread::sleep_for(1ms);
            client.send(info.id, "bulk", ByteView(chunk));
        }
        ASSERT_TRUE(wait_for([&] { return got.load() == kTotal; }, 30s));
        ASSERT_TRUE(wait_for([&] {
            const auto st = client.path_stats(info.id);
            return st && st->bytes_delivered >= kTotal;
        })) << "no sample saw the transfer delivered";

        const auto st = client.path_stats(info.id);
        ASSERT_TRUE(st);
        EXPECT_TRUE(st->valid);
        EXPECT_GT(st->bandwidth_bps, 0u);
        EXPECT_GT(st->srtt_us, 0u);
        EXPECT_TRUE(wait_for([&] {
            std::lock_guard<std::mutex> lock(mu);
            return samples.size() >= 3;
        })) << "the handler is not called on a cadence";
        EXPECT_FALSE(server.path_stats(client.local_id())) << "nobody asked the server to sample";

        client.stop();
        server.stop();
    }
}

// A message larger than the whole send queue is not a slow consumer, and must not
// be answered with a disconnection.
//
// It used to be. The high-water mark was weighed AFTER the message had been added
// to the queue, so any single message bigger than the mark crossed it by itself and
// the peer was dropped on the spot — on an idle connection, over a link draining at
// full speed, with nothing about the peer being slow at all. With the default 8 MiB
// mark that made node.send(peer, ch, 10 MiB) a guaranteed disconnect on the first
// call, delivering none of it, while the wire itself carries blocks up to 64 MiB.
//
// A message cannot be queued by halves, so the size of ONE of them can never be
// evidence that a peer is not keeping up. What is evidence — and what still closes
// the connection — is a caller piling on MORE while the queue is already over the
// mark (the test after this one).
TEST(TransportUdpTest, OneLargeMessageIsNotASlowConsumer) {
    NodeConfig server_cfg = base_config();
    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen = false;
    // 256 KiB before a slow consumer would be dropped, and one message four times
    // that. Under the old rule this was fatal; nothing else about it is unusual.
    client_cfg.send_queue_limit = 256 * 1024;
    constexpr size_t kMessage = 1024 * 1024;

    Node server(server_cfg), client(client_cfg);
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    std::atomic<size_t> got{0};
    server.on("bulk", [&](Peer, ByteView payload) { got += payload.size(); });

    std::atomic<int>         lost{0};
    std::atomic<CloseReason> why{CloseReason::PeerClosed};
    client.on_peer_disconnected([&](const PeerId&, CloseReason reason) {
        why.store(reason);
        ++lost;
    });

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));
    const PeerId peer = client.peers().front().id;

    const std::string big(kMessage, 'B');
    // The answer is still "no room" — the queue really is over its low-water mark —
    // but that is a request to wait, not a death sentence.
    EXPECT_FALSE(client.send(peer, "bulk", ByteView(big)))
        << "a message four times the queue limit reported room to spare";

    ASSERT_TRUE(wait_for([&] { return got.load() == kMessage || lost.load() > 0; }, 30s));
    EXPECT_EQ(lost.load(), 0) << "the peer was dropped for ONE message ("
                              << to_string(why.load()) << ") — nothing was slow here";
    EXPECT_EQ(got.load(), kMessage) << "the message was not delivered in full";
    EXPECT_EQ(client.peer_count(), 1u);

    // And the connection is still usable afterwards, once it has drained.
    ASSERT_TRUE(wait_for([&] { return client.peer_writable(peer); }, 30s));
    const std::string after(16, 'a');
    EXPECT_TRUE(client.send(peer, "bulk", ByteView(after)));
    ASSERT_TRUE(wait_for([&] { return got.load() == kMessage + after.size(); }));

    client.stop();
    server.stop();
}

// The other half of the rule above: ignoring the answer entirely IS what gets a
// peer dropped, and the application is told exactly that. Before CloseReason
// reached on_peer_disconnected, this was indistinguishable from the peer simply
// leaving — so the natural response was to redial and do it all again.
TEST(TransportUdpTest, IgnoringBackpressureDropsThePeerAndSaysWhy) {
    NodeConfig server_cfg = base_config();
    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen = false;
    client_cfg.send_queue_limit = 256 * 1024;

    Node server(server_cfg), client(client_cfg);
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    server.on("bulk", [](Peer, ByteView) {});

    std::atomic<int>         lost{0};
    std::atomic<CloseReason> why{CloseReason::PeerClosed};
    client.on_peer_disconnected([&](const PeerId&, CloseReason reason) {
        why.store(reason);
        ++lost;
    });

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));
    const PeerId peer = client.peers().front().id;

    // Never stop, never wait, never look at the answer — the behaviour the mark
    // exists to catch. 64 MiB offered against a 256 KiB queue.
    const std::string chunk(64 * 1024, 'x');
    for (int i = 0; i < 1024 && lost.load() == 0; ++i)
        client.send(peer, "bulk", ByteView(chunk));

    ASSERT_TRUE(wait_for([&] { return lost.load() > 0; }, 30s))
        << "a sender that ignored every answer kept its peer — the queue is unbounded";
    EXPECT_EQ(why.load(), CloseReason::SlowConsumer)
        << "the peer was dropped for the right thing but told the wrong reason: "
        << to_string(why.load());

    client.stop();
    server.stop();
}

// A message past the wire's own ceiling can never be sent, however long anyone
// waits — so it is refused, and refusing is all that happens. Queueing it would
// hand the peer a block its decoder is obliged to reject, turning "too big" into a
// protocol error and a dead connection at the far end.
TEST(TransportUdpTest, AMessagePastTheBlockCeilingIsRefusedNotFatal) {
    NodeConfig server_cfg = base_config();
    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen = false;

    Node server(server_cfg), client(client_cfg);
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    std::atomic<size_t> got{0};
    server.on("bulk", [&](Peer, ByteView payload) { got += payload.size(); });
    std::atomic<int> lost{0};
    client.on_peer_disconnected([&](const PeerId&, CloseReason) { ++lost; });

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));
    const PeerId peer = client.peers().front().id;

    {   // released before the assertions below, so the test does not sit on it
        const std::string toobig(framer::kMaxBlockSize, 'X');  // + header + tag ⇒ past the cap
        EXPECT_FALSE(client.send(peer, "bulk", ByteView(toobig)));
    }

    // Those bytes were charged against the peer the moment they were handed over
    // and are discharged when the reactor reaches them — which is also where they
    // are refused. Until that happens the peer honestly reports no room, so asking
    // any sooner asks about the refused message rather than about the connection.
    // (Copying 64 MiB into the reactor takes long enough for the two to race, which
    // is how this first showed up: on the machine that was slower at it.)
    ASSERT_TRUE(wait_for([&] { return client.peer_writable(peer); }, 30s))
        << "the refused message left the peer charged for bytes nobody is carrying";

    // A small message behind it still arrives, which is the point: the refusal cost
    // the connection nothing.
    const std::string ok(32, 'o');
    EXPECT_TRUE(client.send(peer, "bulk", ByteView(ok)));
    ASSERT_TRUE(wait_for([&] { return got.load() == ok.size(); }, 30s));
    EXPECT_EQ(lost.load(), 0) << "an oversized message took the connection with it";

    client.stop();
    server.stop();
}

// A Peer handle is what every callback is handed, so replying through it is the
// most ordinary way to write to a peer — and it has to be able to feel
// backpressure like any other sender. While Peer::send() returned void it could
// not: a handler could fill a queue with no way to know, and the bytes it queued
// were invisible to peer_writable() as well, because that path skipped the
// in-transit counter entirely.
TEST(TransportUdpTest, PeerHandleReportsBackpressure) {
    NodeConfig server_cfg = base_config();
    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen = false;
    client_cfg.send_queue_limit = 256 * 1024;   // ⇒ 64 KiB before "no room"

    Node server(server_cfg), client(client_cfg);
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    std::atomic<size_t> got{0};
    server.on("bulk", [&](Peer, ByteView payload) { got += payload.size(); });

    std::atomic<int> lost{0};
    client.on_peer_disconnected([&](const PeerId&, CloseReason) { ++lost; });

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));
    const PeerId peer_id = client.peers().front().id;

    auto handle = client.peer(peer_id);
    ASSERT_TRUE(handle.has_value());
    EXPECT_TRUE(client.peer_writable(peer_id)) << "an idle peer reported no room";

    // One message past the mark, so the answer does not depend on how fast the
    // reactor drains: the bytes are charged to the peer by this very thread before
    // send() returns, and 128 KiB is already past the 64 KiB mark on its own.
    // Anything that waits for the reactor here races it instead of testing it.
    const std::string over_the_mark(128 * 1024, 'p');
    EXPECT_FALSE(handle->send("bulk", ByteView(over_the_mark)))
        << "Peer::send() reported room after being handed twice the mark";
    EXPECT_EQ(lost.load(), 0) << "one message over the mark is not a slow consumer";

    // "No room" meant wait, not lost: it arrives, and then there is room again.
    ASSERT_TRUE(wait_for([&] { return got.load() == over_the_mark.size(); }, 30s))
        << "Peer::send() answered no room and dropped the message with it";
    ASSERT_TRUE(wait_for([&] { return client.peer_writable(peer_id); }, 30s))
        << "the queue filled and never reported draining";

    client.stop();
    server.stop();
}

// The two ways of asking "may I send more?" must not contradict each other.
// send() weighs both halves of what a peer is carrying — what the reactor has
// queued, and what a caller has handed over that the reactor has not taken up
// yet — and peer_writable() has to weigh the same two. If it reports only the
// first, an application pacing itself by waiting on it is told "there is room"
// about a queue it has just filled itself: the connection has not looked at
// those bytes, so nothing about it has changed and no event is coming. It then
// keeps filling until the peer is dropped as a slow consumer.
//
// Parking the client's reactor inside a message handler is what makes this
// deterministic rather than a race with the drain: while it cannot run, nothing
// handed to it can reach the connection, so the in-transit half is the only
// place the bytes are counted.
TEST(TransportUdpTest, PeerWritableWeighsBytesTheReactorHasNotTakenUpYet) {
    NodeConfig server_cfg = base_config();
    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen = false;
    // 1 MiB before the peer would be dropped, so 256 KiB before send() says stop.
    client_cfg.send_queue_limit = 1024 * 1024;

    Node server(server_cfg), client(client_cfg);
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    std::atomic<size_t> got{0};
    server.on("bulk", [&](Peer, ByteView payload) { got += payload.size(); });

    std::atomic<bool> parked{false}, release{false};
    client.on("park", [&](Peer, ByteView) {
        parked = true;
        while (!release.load()) std::this_thread::sleep_for(1ms);
    });

    std::atomic<int> lost{0};
    client.on_peer_disconnected([&](const PeerId&, CloseReason) { ++lost; });

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));

    const PeerId peer = client.peers().front().id;
    EXPECT_TRUE(client.peer_writable(peer)) << "an idle peer reported no room";

    const std::string park_msg = "park";
    server.broadcast("park", ByteView(park_msg));
    ASSERT_TRUE(wait_for([&] { return parked.load(); })) << "the reactor never parked";

    // Hand over chunks until the mark is crossed. The reactor cannot be running,
    // so every one of them is still in transit and none of it has been queued.
    constexpr size_t kChunk = 32 * 1024;
    const std::string chunk(kChunk, 'c');
    size_t offered = 0;
    bool   refused = false;
    for (int i = 0; i < 64 && !refused; ++i) {
        refused = !client.send(peer, "bulk", ByteView(chunk));
        offered += kChunk;
    }
    ASSERT_TRUE(refused) << "offering " << offered << " B never crossed the low-water mark";
    EXPECT_FALSE(client.peer_writable(peer))
        << "reported room in a queue the caller had just filled: send() and "
           "peer_writable() answered the same question differently";

    release = true;
    EXPECT_TRUE(wait_for([&] { return client.peer_writable(peer); }))
        << "the room never came back once the reactor could drain";
    ASSERT_TRUE(wait_for([&] { return got.load() == offered; }, 30s))
        << "backpressure dropped data it should only have delayed (" << got.load()
        << " of " << offered << " B)";
    EXPECT_EQ(lost.load(), 0) << "the peer was dropped although it was never over the mark";

    client.stop();
    server.stop();
}

// Whoever is told "no room" is told when there is room again, however the two threads fall: the
// bytes that made it "no" may be gone by the time the answer arrives.
TEST(TransportUdpTest, NoRoomIsAlwaysFollowedByAnOpening) {
    for (const TransportKind wire : {TransportKind::Tcp, TransportKind::Udp}) {
        SCOPED_TRACE(to_string(wire));
        NodeConfig server_cfg = base_config();
        NodeConfig client_cfg = base_config();
        client_cfg.enable_listen = false;
        client_cfg.preferred_transport = wire;
        client_cfg.transport_fallback_ms = 0;
        client_cfg.send_queue_limit = 1024 * 1024;  // "no" from 256 KiB on
        Node server(server_cfg), client(client_cfg);
        server.on("bulk", [](const Peer&, ByteView) {});
        std::atomic<int> openings{0}, lost{0};
        client.on_peer_writable([&](const Peer&) { ++openings; });
        client.on_peer_disconnected([&](const PeerId&, CloseReason) { ++lost; });
        ASSERT_OK(server.start());
        ASSERT_OK(client.start());
        client.connect("127.0.0.1", server.listen_port());
        ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));

        const PeerId peer = client.peers().front().id;
        const std::string chunk(60 * 1024, 'c');
        const auto end = std::chrono::steady_clock::now() + 1s;
        int refused = 0;
        while (std::chrono::steady_clock::now() < end) {
            const int seen = openings;
            if (client.send(peer, "bulk", ByteView(chunk))) continue;
            ++refused;
            const auto limit = std::chrono::steady_clock::now() + 5s;
            while (openings == seen && std::chrono::steady_clock::now() < limit) std::this_thread::yield();
            ASSERT_GT(openings.load(), seen) << "refusal " << refused << " was never taken back; room now: "
                                             << client.peer_writable(peer);
        }
        EXPECT_GT(refused, 0);
        EXPECT_EQ(lost.load(), 0);
        client.stop();
        server.stop();
    }
}

TEST(TransportUdpTest, TwoNodesConnectOverUdp) {
    NodeConfig server_cfg = base_config();
    server_cfg.enable_tcp = false;              // UDP is the only way in
    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen = false;
    client_cfg.enable_tcp    = false;

    Node server(server_cfg), client(client_cfg);
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    EXPECT_EQ(server.transports(), PeerTransportUdp);

    std::mutex               mutex;
    std::vector<std::string> received;
    server.on("echo", [&](Peer /*peer*/, ByteView payload) {
        std::lock_guard<std::mutex> lock(mutex);
        received.emplace_back(reinterpret_cast<const char*>(payload.data()), payload.size());
    });

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }))
        << "no UDP connection was established";

    const auto peers = client.peers();
    ASSERT_EQ(peers.size(), 1u);
    EXPECT_EQ(peers[0].transport, TransportKind::Udp);

    const std::string msg = "over datagrams";
    client.broadcast("echo", ByteView(msg));
    ASSERT_TRUE(wait_for([&] {
        std::lock_guard<std::mutex> lock(mutex);
        return received.size() == 1;
    })) << "message never arrived";
    {
        std::lock_guard<std::mutex> lock(mutex);
        EXPECT_EQ(received[0], msg);
    }

    client.stop();
    server.stop();
}

// Eight megabytes through the user-space reliability layer, in one direction,
// with the connection's own backpressure in play.
TEST(TransportUdpTest, CarriesABulkTransfer) {
    NodeConfig server_cfg = base_config();
    server_cfg.enable_tcp = false;
    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen = false;
    client_cfg.enable_tcp    = false;

    Node server(server_cfg), client(client_cfg);

    std::atomic<size_t> total{0};
    std::atomic<int>    frames{0};
    server.on("bulk", [&](Peer, ByteView payload) {
        total += payload.size();
        ++frames;
    });

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; }));

    constexpr int    kFrames    = 512;
    constexpr size_t kFrameSize = 16 * 1024;
    const std::string chunk(kFrameSize, 'z');
    for (int i = 0; i < kFrames; ++i) client.broadcast("bulk", ByteView(chunk));

    ASSERT_TRUE(wait_for([&] { return frames.load() == kFrames; }, 30s))
        << "got " << frames.load() << "/" << kFrames << " frames ("
        << total.load() << " bytes)";
    EXPECT_EQ(total.load(), kFrames * kFrameSize);

    client.stop();
    server.stop();
}

// A ceiling set for a peer (PeerNetwork::set_send_ceiling) holds what is sent to
// it, whether set before the peer connects — it goes with the peer to the link
// that comes up — or lifted while it is connected.
TEST(TransportUdpTest, ASendCeilingHoldsWhatGoesToThePeer) {
    NodeConfig server_cfg = base_config();
    server_cfg.enable_tcp = false;
    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen = false;
    client_cfg.enable_tcp    = false;

    Node server(server_cfg), client(client_cfg);
    std::atomic<size_t> total{0};
    server.on("bulk", [&](Peer, ByteView payload) { total += payload.size(); });
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    client.set_send_ceiling(server.local_id(), 2'000'000);
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; }));

    constexpr size_t kChunk = 16 * 1024, kChunks = 32;  // 512 KiB: 2.1 s at 2 Mbit/s
    const std::string chunk(kChunk, 'z');
    const auto send_all = [&] {
        const size_t before = total.load();
        const auto start = std::chrono::steady_clock::now();
        for (size_t i = 0; i < kChunks; ++i) client.broadcast("bulk", ByteView(chunk));
        EXPECT_TRUE(wait_for([&] { return total.load() == before + kChunk * kChunks; }, 30s));
        return std::chrono::steady_clock::now() - start;
    };
    const auto held = send_all();
    EXPECT_GT(held, 1600ms) << "the ceiling did not hold: "
                            << std::chrono::duration_cast<std::chrono::milliseconds>(held).count()
                            << " ms";

    client.set_send_ceiling(server.local_id(), 0);
    EXPECT_LT(send_all(), 500ms) << "the ceiling was not lifted";

    client.stop();
    server.stop();
}

// The mux is one socket in one address family, and a dial outside it can never
// be carried. That has to be settled before the Syn goes out: the kernel refuses
// each such datagram individually and says nothing a stream can act on, so an
// attempt allowed to start looks exactly like a peer that has not answered yet
// and costs the full give-up. Here the client's socket is IPv4 and the target is
// IPv6, so the datagram attempt must be abandoned outright and TCP must carry the
// connection — well inside the fallback delay, which is the proof that nothing
// waited on a timer.
TEST(TransportUdpTest, ADialOutsideTheMuxFamilyGoesStraightToTcp) {
    NodeConfig server_cfg = base_config();
    server_cfg.bind_address = "::1";             // IPv6 listener, both transports

    Node server(server_cfg);
    if (!server.start()) GTEST_SKIP() << "host has no IPv6 loopback";

    NodeConfig client_cfg = base_config();       // binds 127.0.0.1 → IPv4 mux
    client_cfg.enable_listen         = false;
    client_cfg.preferred_transport   = TransportKind::Udp;
    client_cfg.transport_fallback_ms = 5000;     // long enough that waiting it out would show
    Node client(client_cfg);
    ASSERT_OK(client.start());

    const auto started = std::chrono::steady_clock::now();
    client.connect("::1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }))
        << "an IPv6 target was never reached at all";

    const auto elapsed = std::chrono::steady_clock::now() - started;
    EXPECT_LT(elapsed, 2s) << "the unreachable datagram attempt was waited out "
                              "instead of being abandoned at once";

    const auto peers = client.peers();
    ASSERT_EQ(peers.size(), 1u);
    EXPECT_EQ(peers[0].transport, TransportKind::Tcp);

    client.stop();
    server.stop();
}

// A peer that only speaks TCP is still reachable: the UDP attempt fails and the
// dialer brings the other transport in without the caller doing anything.
TEST(TransportUdpTest, FallsBackToTcpWhenTheServerHasNoUdp) {
    NodeConfig server_cfg = base_config();
    server_cfg.enable_udp = false;              // TCP only
    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen        = false;
    client_cfg.preferred_transport  = TransportKind::Udp;
    client_cfg.transport_fallback_ms = 300;     // keep the test brisk

    Node server(server_cfg), client(client_cfg);
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    EXPECT_EQ(server.transports(), PeerTransportTcp);

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }))
        << "the dialer never fell back to TCP";

    const auto peers = client.peers();
    ASSERT_EQ(peers.size(), 1u);
    EXPECT_EQ(peers[0].transport, TransportKind::Tcp);

    client.stop();
    server.stop();
}

// With both transports on both ends, the preferred one wins outright — the
// fallback is never even started, so exactly one connection exists.
TEST(TransportUdpTest, PrefersUdpWhenBothAreAvailable) {
    Node server(base_config());
    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen = false;
    // A shortened fallback delay is what gives the assertion below its teeth: the
    // wait after the dial has to outlast the moment the second transport would have
    // been brought in, or "no TCP attempt appeared" only means "not yet". Still two
    // orders of magnitude above the millisecond a loopback handshake takes, so the
    // preferred transport is in no danger of losing its own race.
    client_cfg.transport_fallback_ms = 300;

    Node client(client_cfg);
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    // Fatal on purpose: without a UDP listener every assertion below fails as a
    // consequence, and the run should name the cause rather than the fallout.
    ASSERT_EQ(server.transports(), PeerTransportTcp | PeerTransportUdp);

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));

    // Several fallback delays' worth of chances for a racing TCP attempt to show up
    // before asserting that it did not. Watching for the duplicate rather than
    // sleeping through the window costs the same when it never comes, and says when
    // it did when it does.
    EXPECT_FALSE(wait_for([&] { return client.peer_count() != 1; }, 500ms))
        << "the fallback transport was raced despite the preferred one winning";
    const auto peers = client.peers();
    ASSERT_EQ(peers.size(), 1u);
    EXPECT_EQ(peers[0].transport, TransportKind::Udp);
    EXPECT_EQ(server.peer_count(), 1u);

    client.stop();
    server.stop();
}

// With no fallback delay both transports really are in flight at once, so the
// supersede path is exercised rather than skipped: the first handshake to finish
// wins and closes its sibling, and neither end may be left holding a duplicate.
TEST(TransportUdpTest, RacingAttemptsLeaveExactlyOnePeer) {
    Node       server(base_config());
    NodeConfig client_cfg           = base_config();
    client_cfg.enable_listen        = false;
    client_cfg.transport_fallback_ms = 1;   // race both from the very start

    Node client(client_cfg);
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));

    // Let the losing attempt finish whatever it was doing before asserting that it
    // did not survive it. Watching for the duplicate rather than sleeping through
    // the window costs the same when none appears, and pins the moment it did when
    // one does — a handshake on loopback settles in a millisecond or two, so this
    // is two orders of magnitude more room than a late arrival needs.
    EXPECT_FALSE(wait_for([&] { return client.peer_count() != 1 || server.peer_count() != 1; },
                          400ms))
        << "a superseded attempt survived: client=" << client.peer_count()
        << " server=" << server.peer_count();

    client.stop();
    server.stop();
}

// The same race, with the two attempts on different reactor threads. UDP is pinned
// to the mux's reactor while TCP round-robins, so the supersede crosses a thread
// boundary: the winner's close for the sibling is a task the other reactor runs
// whenever it gets to it, which may well be after that sibling has finished its own
// handshake. Nothing about the outcome may depend on which side gets there first.
TEST(TransportUdpTest, RacingAttemptsAcrossReactorsLeaveExactlyOnePeer) {
    NodeConfig client_cfg            = base_config();
    client_cfg.enable_listen         = false;
    client_cfg.transport_fallback_ms = 1;   // race both from the very start
    client_cfg.reactor_threads       = 2;

    Node client(client_cfg);
    ASSERT_OK(client.start());

    // The round-robin starts at reactor 0, which is the mux's reactor too, so a
    // pool's *first* dial puts both attempts on one thread and only the next one
    // splits them. Walking it with a second server rather than a second dial to the
    // same one keeps the peer table's duplicate resolution out of the picture.
    std::vector<std::unique_ptr<Node>> servers;
    for (size_t i = 0; i < 2; ++i) {
        servers.push_back(std::make_unique<Node>(base_config()));
        ASSERT_OK(servers.back()->start());
        client.connect("127.0.0.1", servers.back()->listen_port());
        ASSERT_TRUE(wait_for([&] { return client.peer_count() == i + 1; }))
            << "dial " << i << " never produced a peer";
    }

    // Let the losing attempts finish whatever they were doing before asserting that
    // none of them took a winner down with it — and watch for that happening rather
    // than sleeping past it, so a cross-thread supersede that closes the wrong
    // connection is caught where it happens.
    EXPECT_FALSE(wait_for([&] { return client.peer_count() != 2; }, 400ms))
        << "a superseded attempt took its winner down (peers=" << client.peer_count() << ")";
    for (const auto& server : servers)
        EXPECT_EQ(server->peer_count(), 1u) << "a server was left without its peer";

    client.stop();
    for (auto& server : servers) server->stop();
}

// Both transports bind the same port, so one advertised address is dialable
// either way — and identify tells the peer which of them are actually open.
TEST(TransportUdpTest, BothTransportsShareOnePort) {
    Node server(base_config());
    ASSERT_OK(server.start());

    const uint16_t port = server.listen_port();
    ASSERT_NE(port, 0);
    EXPECT_EQ(server.transports(), PeerTransportTcp | PeerTransportUdp);

    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen = false;
    Node client(client_cfg);
    ASSERT_OK(client.start());

    client.connect("127.0.0.1", port);
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; }));
    ASSERT_TRUE(wait_for([&] {
        const auto peers = client.peers();
        return !peers.empty() && peers[0].supported_transports ==
                                     (PeerTransportTcp | PeerTransportUdp);
    })) << "identify never reported the peer's transports";

    client.stop();
    server.stop();
}

// ── Live messages through a Node ────────────────────────────────────────────
//
// The same call on either wire: a lifetime makes a message live, and the far end
// receives it on the channel's handler like any other. Over UDP it travels as
// LIVE frames; over TCP it waits unsealed in a live lane and is dropped there if
// it expires first.
class NodeLiveTest : public ::testing::TestWithParam<TransportKind> {};

TEST_P(NodeLiveTest, ArrivesOnTheChannelsHandlerAndIsCounted) {
    NodeConfig server_cfg = base_config();
    NodeConfig client_cfg = base_config();
    client_cfg.enable_listen       = false;
    client_cfg.preferred_transport = GetParam();
    client_cfg.path_sample_ms      = 20;
    Node server(server_cfg), client(client_cfg);

    std::mutex mutex;
    std::vector<std::string> got;
    server.on("video", [&](Peer, ByteView payload) {
        std::lock_guard<std::mutex> lock(mutex);
        got.emplace_back(payload.begin(), payload.end());
    });
    std::atomic<int> replies{0};
    client.on("ack", [&](Peer, ByteView) { ++replies; });
    server.on("ask", [&](Peer peer, ByteView) { peer.send("ack", ByteView(std::string("ok")), {200ms}); });

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));
    ASSERT_EQ(client.peers().front().transport, GetParam());
    const PeerId peer = client.peers().front().id;

    constexpr int kFrames = 20;
    for (int i = 0; i < kFrames; ++i)
        client.send(peer, "video", ByteView(std::to_string(i) + std::string(i % 5 ? 500 : 40000, 'v')), {1s});
    client.broadcast("video", ByteView(std::string("to everyone")), {1s});
    client.send(peer, "ask", ByteView(std::string("?")), {1s});

    ASSERT_TRUE(wait_for([&] {
        std::lock_guard<std::mutex> lock(mutex);
        return got.size() == kFrames + 1;
    }, 5s));
    {
        std::lock_guard<std::mutex> lock(mutex);
        for (int i = 0; i < kFrames; ++i) {
            const std::string want = std::to_string(i) + std::string(i % 5 ? 500 : 40000, 'v');
            EXPECT_EQ(std::count(got.begin(), got.end(), want), 1) << i;
        }
        EXPECT_EQ(std::count(got.begin(), got.end(), std::string("to everyone")), 1);
    }
    EXPECT_TRUE(wait_for([&] { return replies.load() == 1; }, 5s)) << "a live reply through Peer::send";
    EXPECT_TRUE(wait_for([&] {
        const auto st = client.path_stats(peer);
        return st && st->live_sent == kFrames + 2 && st->live_expired == 0;
    }, 5s)) << "the counters do not add up";
}

INSTANTIATE_TEST_SUITE_P(BothWires, NodeLiveTest, ::testing::Values(TransportKind::Udp, TransportKind::Tcp),
                         [](const auto& param_info) { return std::string(to_string(param_info.param)); });
