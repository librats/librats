#include <gtest/gtest.h>
#include "test_status.h"
#include "test_paths.h"
#include "test_raw_peer.h"
#include "udp_forwarder.h"

#include "librats/node/node.h"
#include "librats/subsystems/hole_punch.h"
#include "librats/subsystems/relay.h"
#include "librats/wire/frame.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace librats;
using namespace std::chrono_literals;

namespace {

template <typename Pred>
bool wait_for(Pred pred, std::chrono::milliseconds timeout = 20s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(1ms);
    }
    return pred();
}

/// `wire` is what this node dials over first — and so what its leg to a relay
/// will be: a relay forwards the datagrams of a circuit whose legs are both UDP,
/// and carries a byte stream otherwise.
NodeConfig listening_config(TransportKind wire = TransportKind::Udp) {
    NodeConfig c;
    c.bind_address        = "127.0.0.1";
    c.security            = NodeConfig::Security::Noise;
    c.protocol            = librats_test::test_protocol();
    c.preferred_transport = wire;
    return c;
}

/// A relay that will carry circuits for others.
Relay::Config serving() {
    Relay::Config c;
    c.serve = true;
    return c;
}

/// How a peer is currently reached, or nullopt when it is not a peer at all.
std::optional<TransportKind> transport_to(Node& node, const PeerId& id) {
    for (const PeerInfo& info : node.peers())
        if (info.id == id) return info.transport;
    return std::nullopt;
}

bool relayed(Node& node, const PeerId& id) {
    const auto t = transport_to(node, id);
    return t && *t == TransportKind::Relay;
}

// The wire form, spelled out here rather than reached through the subsystem, so the
// tests below pin the format the two ends agree on and not just the code that
// happens to produce it. See the comment at the top of relay.cpp.
//   [u8 ver=1][u8 op][u32 circuit][body]
constexpr uint8_t kOpOpen    = 1;
constexpr uint8_t kOpDeny    = 4;
constexpr uint8_t kOpProbe   = 8;
constexpr uint8_t kOpProbeOk = 9;
constexpr uint8_t kOpProbeNone = 11;

constexpr uint8_t kDenyNoTarget      = 0;
constexpr uint8_t kDenyNotPermitted  = 1;
constexpr uint8_t kDenyResourceLimit = 2;
constexpr uint8_t kDenyLoop          = 4;

Bytes relay_message(uint8_t op, uint32_t circuit) {
    return Bytes{1, op,
                 static_cast<uint8_t>(circuit >> 24), static_cast<uint8_t>(circuit >> 16),
                 static_cast<uint8_t>(circuit >> 8),  static_cast<uint8_t>(circuit)};
}

void append_id(Bytes& out, const PeerId& id) {
    const auto& raw = id.bytes();
    out.insert(out.end(), raw.begin(), raw.end());
}

Bytes open_request(uint32_t circuit, const PeerId& dst, uint32_t window = 65536) {
    Bytes msg = relay_message(kOpOpen, circuit);
    append_id(msg, dst);
    msg.push_back(static_cast<uint8_t>(window >> 24));
    msg.push_back(static_cast<uint8_t>(window >> 16));
    msg.push_back(static_cast<uint8_t>(window >> 8));
    msg.push_back(static_cast<uint8_t>(window));
    return msg;
}

Bytes probe_request(const PeerId& dst) {
    Bytes msg = relay_message(kOpProbe, 0);
    append_id(msg, dst);
    return msg;
}

/// A node with no Relay subsystem that watches the relay wire directly, so a test
/// can see exactly what a relay answers rather than inferring it from behaviour.
class Watcher {
public:
    explicit Watcher(Node& node) {
        node.on(MessageType::Relay, [this](const Peer&, ByteView payload) {
            std::lock_guard<std::mutex> lock(mutex_);
            seen_.emplace_back(payload.begin(), payload.end());
        });
    }

    /// The reason byte of the first Deny seen, or nullopt if none arrived.
    std::optional<uint8_t> deny_reason() const {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const Bytes& msg : seen_)
            if (msg.size() >= 7 && msg[1] == kOpDeny) return msg[6];
        return std::nullopt;
    }

    size_t count_of(uint8_t op) const {
        std::lock_guard<std::mutex> lock(mutex_);
        size_t n = 0;
        for (const Bytes& msg : seen_)
            if (msg.size() >= 2 && msg[1] == op) ++n;
        return n;
    }

    size_t total() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return seen_.size();
    }

private:
    mutable std::mutex mutex_;
    std::vector<Bytes> seen_;
};

/// Two peers and the node between them, wired up and connected — the shape every
/// test below starts from.
struct Trio {
    Node hub;
    Node a;
    Node b;
    Relay* relay_hub = nullptr;
    Relay* relay_a   = nullptr;
    Relay* relay_b   = nullptr;

    Trio(Relay::Config hub_config = serving(),
         Relay::Config end_config = Relay::Config(),
         TransportKind a_wire = TransportKind::Udp, TransportKind b_wire = TransportKind::Udp)
        : hub(listening_config()), a(listening_config(a_wire)), b(listening_config(b_wire)) {
        relay_hub = hub.add_subsystem(std::make_unique<Relay>(hub_config));
        relay_a   = a.add_subsystem(std::make_unique<Relay>(end_config));
        relay_b   = b.add_subsystem(std::make_unique<Relay>(end_config));
    }

    bool start() {
        if (!hub.start() || !a.start() || !b.start()) return false;
        a.connect("127.0.0.1", hub.listen_port());
        b.connect("127.0.0.1", hub.listen_port());
        return wait_for([this] { return hub.peer_count() == 2; });
    }

    ~Trio() {
        a.stop();
        b.stop();
        hub.stop();
    }
};

} // namespace

// The whole point, end to end: A and B have never met and neither can dial the
// other — they know only the hub. A asks for a way through, the hub carries the
// bytes, and what comes out the other side is an ordinary peer: authenticated,
// encrypted end to end, and usable by every part of the API that takes a peer.
TEST(RelayE2E, ConnectsTwoPeersThroughACommonRelay) {
    Trio trio;

    // Registered before start(), as the node's contract requires: the callback
    // lists are read by reactor threads and are not guarded for late writers.
    std::atomic<int> received{0};
    std::string      last;
    std::mutex       mutex;
    trio.b.on("chat", [&](const Peer&, ByteView payload) {
        std::lock_guard<std::mutex> lock(mutex);
        last.assign(reinterpret_cast<const char*>(payload.data()), payload.size());
        ++received;
    });

    ASSERT_TRUE(trio.start()) << "peers never reached the hub";

    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()))
        << "the attempt was refused before it started";

    ASSERT_TRUE(wait_for([&] { return trio.a.peer(trio.b.local_id()).has_value(); }))
        << "A never reached B";
    ASSERT_TRUE(wait_for([&] { return trio.b.peer(trio.a.local_id()).has_value(); }))
        << "B never saw A";

    // Both ends know the link for what it is — which is what lets the peer table
    // replace it later, and what an application would check before, say, starting a
    // large transfer over it.
    EXPECT_TRUE(relayed(trio.a, trio.b.local_id()));
    EXPECT_TRUE(relayed(trio.b, trio.a.local_id()));

    // And it is a peer in every ordinary sense.
    const std::string hello = "hello through the middle";
    trio.a.send(trio.b.local_id(), "chat", ByteView(hello));
    ASSERT_TRUE(wait_for([&] { return received.load() == 1; })) << "the message never arrived";
    {
        std::lock_guard<std::mutex> lock(mutex);
        EXPECT_EQ(last, hello);
    }

    EXPECT_EQ(trio.relay_hub->carried_circuits(), 1u);
    EXPECT_EQ(trio.relay_hub->forwarded_circuits(), 1u) << "both legs are UDP: datagrams forwarded";
    EXPECT_GT(trio.relay_hub->carried_bytes(), 0u);
    // The attempt is retired the moment the peer is there, rather than aging out.
    EXPECT_TRUE(wait_for([&] { return trio.relay_a->attempts() == 0u; }, 3s));
}

// A payload far larger than one data chunk and than the credit window has to arrive
// whole: the window is a brake on a relayed path, never a filter.
// The tests that hold for both forms a circuit takes: an end-to-end datagram
// connection the relay forwards (UDP legs) and the byte stream it carries (TCP).
class RelayForms : public ::testing::TestWithParam<TransportKind> {
protected:
    TransportKind wire() const { return GetParam(); }
    size_t        forwarded() const { return wire() == TransportKind::Udp ? 1u : 0u; }
};

INSTANTIATE_TEST_SUITE_P(RelayE2E, RelayForms,
                         ::testing::Values(TransportKind::Udp, TransportKind::Tcp),
                         [](const auto& param_info) { return std::string(to_string(param_info.param)); });

TEST_P(RelayForms, CarriesAPayloadLargerThanTheWindow) {
    Trio trio(serving(), Relay::Config(), wire(), wire());

    constexpr size_t kSize = 3 * 1024 * 1024;   // several windows' worth
    std::string      payload(kSize, '\0');
    for (size_t i = 0; i < kSize; ++i) payload[i] = static_cast<char>(i * 31 + 7);

    std::atomic<size_t> got{0};
    std::atomic<bool>   intact{false};
    trio.b.on("bulk", [&](const Peer&, ByteView data) {
        intact.store(data.size() == kSize &&
                     std::equal(data.begin(), data.end(),
                                reinterpret_cast<const uint8_t*>(payload.data())));
        got.store(data.size());
    });

    ASSERT_TRUE(trio.start());

    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return trio.a.peer(trio.b.local_id()).has_value(); }));

    EXPECT_EQ(trio.relay_hub->forwarded_circuits(), forwarded());

    trio.a.send(trio.b.local_id(), "bulk", ByteView(payload));
    ASSERT_TRUE(wait_for([&] { return got.load() == kSize; }, 30s))
        << "only " << got.load() << " of " << kSize << " bytes arrived";
    EXPECT_TRUE(intact.load()) << "the payload arrived corrupted or out of order";
}

// Carrying other peers' traffic is opt-in, and a node that has not opted in must
// not quietly do it anyway. This is the default, so getting it wrong would put
// every node in the mesh on the hook for somebody else's bandwidth.
TEST(RelayE2E, ANodeThatDoesNotServeCarriesNothing) {
    // A short attempt window. What is under test is what a non-serving node does,
    // not how long the default waits before giving up — and at the default this one
    // test sets the wall-clock of the entire suite.
    Relay::Config ends;
    ends.open_timeout = 500ms;

    Trio trio(/*hub_config=*/Relay::Config{}, ends);   // the hub does NOT serve
    ASSERT_TRUE(trio.start());

    EXPECT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()))
        << "the attempt should still start; there is no way to know in advance";

    // Wait out the whole attempt rather than sampling for an arbitrary while: with
    // nobody answering the probe there is nothing to open a circuit through, so the
    // attempt ends in its own time and what follows describes its entire life
    // rather than a window somewhere inside it.
    ASSERT_TRUE(wait_for([&] { return trio.relay_a->attempts() == 0u; }, 5s))
        << "the attempt never gave up";
    EXPECT_FALSE(trio.a.peer(trio.b.local_id()).has_value())
        << "a circuit was carried by a node that never offered to";
    EXPECT_EQ(trio.relay_hub->carried_circuits(), 0u);
    EXPECT_EQ(trio.relay_a->circuits(), 0u);
}

// A node that carries circuits says so as each peer connects, and is asked
// first: among a room's many peers that relay nothing, one probe finds it.
TEST(RelayE2E, ANodeThatServesIsAskedFirst) {
    Relay::Config ends;
    ends.max_probes = 1;
    Trio trio(serving(), ends);
    std::vector<std::unique_ptr<Node>> others;
    for (int i = 0; i < 4; ++i) {
        others.push_back(std::make_unique<Node>(listening_config()));
        others.back()->add_subsystem(std::make_unique<Relay>(Relay::Config{}));
        ASSERT_OK(others.back()->start());
    }
    ASSERT_TRUE(trio.start());
    for (auto& other : others) trio.a.connect("127.0.0.1", other->listen_port());
    ASSERT_TRUE(wait_for([&] { return trio.a.peer_count() == 5; }));
    ASSERT_TRUE(wait_for([&] { return trio.relay_a->serves(trio.hub.local_id()); }));
    EXPECT_FALSE(trio.relay_a->serves(others.front()->local_id()));

    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()));
    EXPECT_TRUE(wait_for([&] { return relayed(trio.a, trio.b.local_id()); }));
    for (auto& other : others) other->stop();
}

// A relay only ever forwards between peers it already holds. It never dials and
// never resolves an address, which is what keeps it from being turned into an open
// reflector for traffic aimed at somebody who never connected to it.
TEST(RelayE2E, ARelayRefusesATargetItDoesNotHold) {
    Node hub(listening_config());
    Node client(listening_config());
    hub.add_subsystem(std::make_unique<Relay>(serving()));

    Watcher watcher(client);   // no Relay subsystem: the test reads the wire itself
    ASSERT_OK(hub.start());
    ASSERT_OK(client.start());

    client.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 1; }));

    std::array<uint8_t, PeerId::kSize> raw{};
    raw[0] = 0xEE;
    const PeerId stranger = *PeerId::from_bytes(ByteView(raw.data(), raw.size()));

    client.send(hub.local_id(), MessageType::Relay, ByteView(open_request(2, stranger)));
    ASSERT_TRUE(wait_for([&] { return watcher.deny_reason().has_value(); }, 5s))
        << "the relay neither carried nor refused the request";
    EXPECT_EQ(*watcher.deny_reason(), kDenyNoTarget);

    // And it does not even admit to knowing a stranger when asked: it says no.
    client.send(hub.local_id(), MessageType::Relay, ByteView(probe_request(stranger)));
    ASSERT_TRUE(wait_for([&] { return watcher.count_of(kOpProbeNone) == 1u; }, 5s))
        << "the relay left the probe unanswered";
    EXPECT_EQ(watcher.count_of(kOpProbeOk), 0u);

    client.stop();
    hub.stop();
}

// A node that is not serving says so rather than staying silent, so a client can
// move on to the next candidate instead of waiting out its timeout.
TEST(RelayE2E, ANodeThatDoesNotServeSaysSo) {
    Node hub(listening_config());
    Node client(listening_config());
    hub.add_subsystem(std::make_unique<Relay>(Relay::Config{}));   // serve = false

    Watcher watcher(client);
    ASSERT_OK(hub.start());
    ASSERT_OK(client.start());

    client.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 1; }));

    client.send(hub.local_id(), MessageType::Relay,
                ByteView(open_request(2, client.local_id())));
    ASSERT_TRUE(wait_for([&] { return watcher.deny_reason().has_value(); }, 5s));
    EXPECT_EQ(*watcher.deny_reason(), kDenyNotPermitted);

    // And a probe is answered no, so the asker need not wait for it.
    std::array<uint8_t, PeerId::kSize> raw{};
    raw[0] = 0xEE;
    const PeerId stranger = *PeerId::from_bytes(ByteView(raw.data(), raw.size()));
    client.send(hub.local_id(), MessageType::Relay, ByteView(probe_request(stranger)));
    ASSERT_TRUE(wait_for([&] { return watcher.count_of(kOpProbeNone) == 1u; }, 5s));
    EXPECT_EQ(watcher.count_of(kOpProbeOk), 0u);

    client.stop();
    hub.stop();
}

// Circuits must not be chained. A chain multiplies one pair's bytes across several
// relays and gives a loop somewhere to form, so a node refuses the moment either
// end is itself only reachable through a relay — and it does not even answer a
// probe for such a peer. Tested on a node that DOES serve, so the refusal is the
// chain rule itself rather than a blanket "not offering that".
TEST(RelayE2E, CircuitsAreNotChained) {
    Trio trio(serving(), serving());   // A serves too
    ASSERT_TRUE(trio.start());

    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return relayed(trio.a, trio.b.local_id()); }));

    Node onward(listening_config());
    Watcher watcher(onward);
    ASSERT_OK(onward.start());
    onward.connect("127.0.0.1", trio.a.listen_port());
    ASSERT_TRUE(wait_for([&] { return onward.peer_count() >= 1; }));

    onward.send(trio.a.local_id(), MessageType::Relay,
                ByteView(open_request(2, trio.b.local_id())));
    ASSERT_TRUE(wait_for([&] { return watcher.deny_reason().has_value(); }, 5s));
    EXPECT_EQ(*watcher.deny_reason(), kDenyLoop) << "a circuit was extended into a chain";

    // Nor will it point anyone at a peer it only reaches by relay: it says no.
    onward.send(trio.a.local_id(), MessageType::Relay,
                ByteView(probe_request(trio.b.local_id())));
    ASSERT_TRUE(wait_for([&] { return watcher.count_of(kOpProbeNone) == 1u; }, 5s));
    EXPECT_EQ(watcher.count_of(kOpProbeOk), 0u);

    onward.stop();
}

// One peer must not be able to take the whole relay. The per-peer cap is what keeps
// a single client from spending everything a relay is willing to give.
TEST(RelayE2E, OnePeerCannotTakeMoreCircuitsThanItsShare) {
    Relay::Config hub_config = serving();
    hub_config.max_circuits_per_peer = 1;

    Node hub(listening_config());
    Node client(listening_config());
    Node target(listening_config());
    hub.add_subsystem(std::make_unique<Relay>(hub_config));
    target.add_subsystem(std::make_unique<Relay>(Relay::Config{}));

    Watcher watcher(client);
    ASSERT_OK(hub.start());
    ASSERT_OK(client.start());
    ASSERT_OK(target.start());

    client.connect("127.0.0.1", hub.listen_port());
    target.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 2; }));

    // The first is carried; the second is over the client's share.
    client.send(hub.local_id(), MessageType::Relay,
                ByteView(open_request(2, target.local_id())));
    ASSERT_TRUE(wait_for([&] {
        return hub.subsystem<Relay>()->carried_circuits() == 1u;
    }, 5s)) << "the first circuit was not carried";

    client.send(hub.local_id(), MessageType::Relay,
                ByteView(open_request(4, target.local_id())));
    ASSERT_TRUE(wait_for([&] { return watcher.deny_reason().has_value(); }, 5s));
    EXPECT_EQ(*watcher.deny_reason(), kDenyResourceLimit);
    EXPECT_EQ(hub.subsystem<Relay>()->carried_circuits(), 1u);
    EXPECT_EQ(hub.subsystem<Relay>()->refused_circuits(), 1u);

    target.stop();
    client.stop();
    hub.stop();
}

// A relay that is full says no to a probe, and counts it — but only for a peer it
// holds: one it could not have carried anyway is no sign that it needs more room.
TEST(RelayE2E, AFullRelayCountsWhatItTurnsDown) {
    Relay::Config hub_config = serving();
    hub_config.max_circuits = 0;

    Node hub(listening_config());
    Node client(listening_config());
    Node target(listening_config());
    Node stranger(listening_config());
    hub.add_subsystem(std::make_unique<Relay>(hub_config));

    Watcher watcher(client);
    ASSERT_OK(hub.start());
    ASSERT_OK(client.start());
    ASSERT_OK(target.start());
    client.connect("127.0.0.1", hub.listen_port());
    target.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 2; }));

    client.send(hub.local_id(), MessageType::Relay, ByteView(probe_request(stranger.local_id())));
    ASSERT_TRUE(wait_for([&] { return watcher.count_of(kOpProbeNone) == 1u; }, 5s));
    EXPECT_EQ(hub.subsystem<Relay>()->refused_circuits(), 0u);

    client.send(hub.local_id(), MessageType::Relay, ByteView(probe_request(target.local_id())));
    ASSERT_TRUE(wait_for([&] { return watcher.count_of(kOpProbeNone) == 2u; }, 5s));
    EXPECT_EQ(hub.subsystem<Relay>()->refused_circuits(), 1u);

    target.stop();
    client.stop();
    hub.stop();
}

// A relay's cost is bounded by rate, and a circuit past it is slowed, never cut:
// a transfer through a capped relay takes as long as the cap says, arrives
// whole, and the peers stay peers. Both forms are held — a forwarded circuit by
// the mux's queue, a byte stream by its credit.
TEST_P(RelayForms, ACircuitIsHeldToItsRate) {
    Relay::Config hub_config = serving();
    hub_config.max_circuit_rate_bps = 8'000'000;   // 1 MB/s
    hub_config.circuit_burst        = 250ms;

    Trio trio(hub_config, Relay::Config(), wire(), wire());

    constexpr size_t     kSize = 3 * 1000 * 1000;
    std::atomic<bool>    got{false};
    std::atomic<bool>    lost{false};
    trio.b.on("bulk", [&](const Peer&, ByteView data) { got.store(data.size() == kSize); });
    trio.a.on_peer_disconnected([&](const PeerId& id, CloseReason) {
        if (id == trio.b.local_id()) lost.store(true);
    });

    ASSERT_TRUE(trio.start());
    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return trio.a.peer(trio.b.local_id()).has_value(); }));
    EXPECT_EQ(trio.relay_hub->forwarded_circuits(), forwarded());

    const std::string payload(kSize, 'x');
    const auto start = std::chrono::steady_clock::now();
    trio.a.send(trio.b.local_id(), "bulk", ByteView(payload));
    ASSERT_TRUE(wait_for([&] { return got.load(); }, 20s)) << "the transfer never finished";
    const double took = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();

    // Three seconds' worth at the rate, less the burst and a window (or queue)
    // already in hand — and nowhere near the milliseconds loopback takes uncapped.
    EXPECT_GE(took, 2.0) << "the circuit was not held to its rate";
    EXPECT_LE(took, 8.0) << "held far below its rate";
    EXPECT_FALSE(lost.load()) << "the circuit was cut instead of slowed";
    EXPECT_EQ(trio.relay_hub->carried_circuits(), 1u);
}

// When the node in the middle goes, so does everything riding on it — promptly, and
// as an ordinary disconnection rather than a peer that has quietly stopped
// answering.
TEST_P(RelayForms, LosingTheRelayEndsTheCircuit) {
    Trio trio(serving(), Relay::Config(), wire(), wire());

    std::atomic<bool> lost{false};
    trio.b.on_peer_disconnected([&](const PeerId& id, CloseReason) {
        if (id == trio.a.local_id()) lost.store(true);
    });

    ASSERT_TRUE(trio.start());

    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return trio.b.peer(trio.a.local_id()).has_value(); }));

    trio.hub.stop();
    EXPECT_TRUE(wait_for([&] { return lost.load(); }, 10s))
        << "B never noticed that the path to A was gone";
    EXPECT_TRUE(wait_for([&] { return trio.relay_a->circuits() == 0u; }, 5s));
}

// A relay that dies while the circuit through it is still being set up must not
// take the whole attempt with it. Relays are volunteers and their churn is normal,
// so the answers other relays already gave are exactly what the attempt is holding
// them for. The target here runs no Relay subsystem, which makes it a peer the hubs
// can reach and forward to but that never answers — so the circuit stays half-open
// and the test can kill the carrier at the one moment that matters.
TEST(RelayE2E, ARelayThatDiesMidOpenIsReplacedByAnother) {
    Node hub1(listening_config());
    Node hub2(listening_config());
    Node a(listening_config());
    Node target(listening_config());   // deliberately no Relay: it will never answer

    Relay* relay_hub1 = hub1.add_subsystem(std::make_unique<Relay>(serving()));
    Relay* relay_hub2 = hub2.add_subsystem(std::make_unique<Relay>(serving()));
    Relay* relay_a    = a.add_subsystem(std::make_unique<Relay>(Relay::Config()));

    ASSERT_OK(hub1.start());
    ASSERT_OK(hub2.start());
    ASSERT_OK(a.start());
    ASSERT_OK(target.start());

    a.connect("127.0.0.1", hub1.listen_port());
    a.connect("127.0.0.1", hub2.listen_port());
    target.connect("127.0.0.1", hub1.listen_port());
    target.connect("127.0.0.1", hub2.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub1.peer_count() == 2 && hub2.peer_count() == 2; }))
        << "the two hubs never saw both ends";

    ASSERT_TRUE(relay_a->connect_via_relay(target.local_id()));

    // Both hubs answer the probe; A commits to one of them. Which one is a race, so
    // the test asks the hubs rather than assuming.
    ASSERT_TRUE(wait_for([&] {
        return relay_hub1->carried_circuits() == 1u || relay_hub2->carried_circuits() == 1u;
    })) << "A never opened a circuit through either hub";

    const bool through_first = relay_hub1->carried_circuits() == 1u;
    Node&  carrier = through_first ? hub1 : hub2;
    Relay* spare   = through_first ? relay_hub2 : relay_hub1;
    ASSERT_EQ(spare->carried_circuits(), 0u) << "the spare was used before it was needed";

    // The carrier goes away with the circuit still half-open.
    carrier.stop();

    EXPECT_TRUE(wait_for([&] { return spare->carried_circuits() == 1u; }, 5s))
        << "the attempt died with its carrier instead of trying the relay still standing";
    EXPECT_EQ(relay_a->attempts(), 1u) << "the attempt should still be running";

    a.stop();
    target.stop();
    hub1.stop();
    hub2.stop();
}

// Malformed input is dropped, never acted on. Every one of these is a message a
// hostile peer can send for free, so the requirement is simply that the node is
// still there afterwards and still relaying.
TEST(RelayE2E, IgnoresMalformedMessages) {
    Node hub(listening_config());
    Node client(listening_config());
    hub.add_subsystem(std::make_unique<Relay>(serving()));

    Watcher watcher(client);
    ASSERT_OK(hub.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 1; }));

    const std::vector<Bytes> junk = {
        Bytes{},                                  // empty
        Bytes{1},                                 // a version and nothing else
        Bytes{1, kOpOpen},                        // no circuit id
        Bytes{1, kOpOpen, 0, 0, 0, 2},            // an Open with no destination
        Bytes{1, kOpOpen, 0, 0, 0, 2, 0xAB},      // a truncated destination
        Bytes{9, kOpOpen, 0, 0, 0, 2},            // a version we do not speak
        Bytes{1, 0xFE, 0, 0, 0, 2},               // an op we do not know
        Bytes{1, kOpProbe, 0, 0, 0, 0},           // a probe for nobody
        relay_message(5 /*Data*/, 12345),         // data on a circuit that never was
    };
    for (const Bytes& msg : junk)
        client.send(hub.local_id(), MessageType::Relay, ByteView(msg));

    std::this_thread::sleep_for(300ms);
    EXPECT_EQ(hub.peer_count(), 1u) << "the relay dropped its peer over malformed input";
    EXPECT_EQ(hub.subsystem<Relay>()->carried_circuits(), 0u);

    // Still working afterwards, which is the part that matters.
    std::array<uint8_t, PeerId::kSize> raw{};
    raw[0] = 0x11;
    client.send(hub.local_id(), MessageType::Relay,
                ByteView(open_request(2, *PeerId::from_bytes(ByteView(raw.data(), raw.size())))));
    EXPECT_TRUE(wait_for([&] { return watcher.deny_reason().has_value(); }, 5s));

    client.stop();
    hub.stop();
}

// The ladder: when a punch cannot possibly work, the target is handed on rather
// than written off. Here HolePunch is configured so it has nothing it could
// advertise, which is the same dead end a symmetric NAT produces — and the peer
// still ends up connected, over a circuit.
TEST(RelayE2E, AHolePunchThatCannotWorkFallsBackToARelay) {
    HolePunch::Config punch_config;
    punch_config.max_addresses = 0;   // nothing to advertise: a punch is impossible

    Node hub(listening_config());
    Node a(listening_config());
    Node b(listening_config());

    hub.add_subsystem(std::make_unique<Relay>(serving()));
    // Attached after Relay on purpose: HolePunch resolves RelayService in start(),
    // which is exactly the ordering this has to work under.
    a.add_subsystem(std::make_unique<Relay>(Relay::Config{}));
    auto* punch_a = a.add_subsystem(std::make_unique<HolePunch>(punch_config));
    b.add_subsystem(std::make_unique<Relay>(Relay::Config{}));
    b.add_subsystem(std::make_unique<HolePunch>(punch_config));

    ASSERT_OK(hub.start());
    ASSERT_OK(a.start());
    ASSERT_OK(b.start());
    a.connect("127.0.0.1", hub.listen_port());
    b.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 2; }));

    EXPECT_FALSE(punch_a->punch(b.local_id())) << "a punch with nothing to advertise ran anyway";
    EXPECT_TRUE(wait_for([&] { return a.peer(b.local_id()).has_value(); }, 20s))
        << "the punch failed and nothing took over";
    EXPECT_TRUE(relayed(a, b.local_id()));

    a.stop();
    b.stop();
    hub.stop();
}

// A direct link gone dead — the peer moved, and neither NAT lets the other in any
// more — reaches nobody: a circuit is asked for all the same, which the far end
// takes too, and at both ends it takes the dead link's place (Node's standby).
// While the link answers, a circuit is no more asked for than before.
TEST(RelayE2E, ACircuitTakesThePlaceOfADirectLinkGoneDead) {
    Trio trio;
    std::atomic<int> disconnects{0}, rerouted{0}, heard{0};
    for (Node* node : {&trio.a, &trio.b}) {
        node->on_peer_path([](const Peer&, const PathStats&) {});  // whether a link answers
        node->on_peer_disconnected([&](const PeerId&, CloseReason) { ++disconnects; });
        node->on_peer_rerouted([&](const Peer&) { ++rerouted; });
    }
    trio.b.on("chat", [&](const Peer&, ByteView) { ++heard; });
    ASSERT_TRUE(trio.start());
    librats_test::UdpForwarder path(trio.b.listen_port());
    trio.a.connect("127.0.0.1", path.port());
    ASSERT_TRUE(wait_for([&] {
        return trio.a.peer(trio.b.local_id()).has_value() && trio.b.peer(trio.a.local_id()).has_value();
    }));
    EXPECT_FALSE(trio.relay_a->connect_via_relay(trio.b.local_id()))
        << "a circuit asked for to a peer whose link answers";

    path.cut();
    const auto speak_until = [&](auto pred) {
        const std::string probe = "probe";
        const auto deadline = std::chrono::steady_clock::now() + 10s;
        while (!pred() && std::chrono::steady_clock::now() < deadline) {
            trio.a.send(trio.b.local_id(), "probe", ByteView(probe));
            trio.b.send(trio.a.local_id(), "probe", ByteView(probe));
            std::this_thread::sleep_for(50ms);
        }
        return pred();
    };
    ASSERT_TRUE(speak_until([&] {
        return !trio.a.answers(trio.b.local_id()) && !trio.b.answers(trio.a.local_id());
    }));
    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()));
    EXPECT_TRUE(speak_until([&] { return rerouted.load() == 2; })) << "the circuit never took over";
    EXPECT_TRUE(relayed(trio.a, trio.b.local_id()));
    EXPECT_TRUE(relayed(trio.b, trio.a.local_id()));
    EXPECT_EQ(disconnects.load(), 0);
    const std::string hello = "through the middle";
    trio.a.send(trio.b.local_id(), "chat", ByteView(hello));
    EXPECT_TRUE(wait_for([&] { return heard.load() == 1; }, 5s));
}

// And the other direction: a circuit is a fallback, not a destination. Once the two
// ends are peers they can arrange a punch over the very circuit carrying them, and
// when it lands the peer table prefers the direct link at BOTH ends — swapping the
// route with no disconnect, so the application never sees the seam.
TEST(RelayE2E, ARelayedPeerIsUpgradedToADirectLink) {
    Node hub(listening_config());
    Node a(listening_config());
    Node b(listening_config());

    hub.add_subsystem(std::make_unique<Relay>(serving()));
    hub.add_subsystem(std::make_unique<HolePunch>());   // the hub carries the rendezvous too
    auto* relay_hub = hub.subsystem<Relay>();
    auto* relay_a = a.add_subsystem(std::make_unique<Relay>(Relay::Config{}));
    a.add_subsystem(std::make_unique<HolePunch>());
    b.add_subsystem(std::make_unique<Relay>(Relay::Config{}));
    b.add_subsystem(std::make_unique<HolePunch>());

    std::atomic<int> disconnects{0};
    a.on_peer_disconnected([&](const PeerId& id, CloseReason) {
        if (id == b.local_id()) ++disconnects;
    });
    // The upgrade can be quick enough that polling would never catch the circuit,
    // so the transport is recorded at the instant the peer appears. Without this the
    // test would pass just as happily if the two had connected directly all along,
    // which is precisely what it is meant to rule out.
    std::atomic<bool> connected_seen{false};
    std::atomic<bool> arrived_relayed{false};
    a.on_peer_connected([&](const Peer& peer) {
        if (peer.id() != b.local_id()) return;
        const auto info = peer.info();
        arrived_relayed.store(info && info->transport == TransportKind::Relay);
        connected_seen.store(true);
    });

    ASSERT_OK(hub.start());
    ASSERT_OK(a.start());
    ASSERT_OK(b.start());
    a.connect("127.0.0.1", hub.listen_port());
    b.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 2; }));
    // A punch needs to know an endpoint of its own, which is learned from a
    // datagram peer's identify.
    ASSERT_TRUE(wait_for([&] {
        return !a.nat_status().external_udp_endpoints().empty() &&
               !b.nat_status().external_udp_endpoints().empty();
    })) << "no external datagram endpoint was learned from the hub";

    ASSERT_TRUE(relay_a->connect_via_relay(b.local_id()));
    // Waiting on the EVENT, not on the peer table: the table is populated a moment
    // before the callbacks run, so watching it would race the very thing being read.
    ASSERT_TRUE(wait_for([&] { return connected_seen.load(); })) << "A never reached B";
    ASSERT_TRUE(arrived_relayed.load()) << "B did not arrive over a circuit at all";
    ASSERT_GT(relay_hub->carried_bytes(), 0u) << "the hub never carried anything";

    // The circuit gives way to a direct link, at both ends.
    EXPECT_TRUE(wait_for([&] {
        const auto t = transport_to(a, b.local_id());
        return t && *t != TransportKind::Relay;
    }, 25s)) << "the relayed peer was never upgraded";
    EXPECT_TRUE(wait_for([&] {
        const auto t = transport_to(b, a.local_id());
        return t && *t != TransportKind::Relay;
    }, 10s));

    // And the upgrade was seamless: the peer never went away and came back.
    EXPECT_EQ(disconnects.load(), 0) << "the application saw the peer disconnect mid-upgrade";

    a.stop();
    b.stop();
    hub.stop();
}

// The same upgrade, reached the way it actually happens in the field. The test
// above asks for a circuit directly, which leaves the punch's cooldown out of the
// story; here the circuit exists BECAUSE a punch gave up, and giving up is exactly
// what starts that cooldown. The escalation and the cooldown are two answers to the
// same event, and if the cooldown wins the upgrade is refused before it starts —
// nothing asks a second time, and the circuit outlives its purpose for the whole
// life of the peer. So this pins that handing a target to the relay retires it.
TEST(RelayE2E, GivingUpOnAPunchDoesNotBlockTheUpgradeItEscalatedInto) {
    HolePunch::Config punch_config;
    punch_config.attempts      = 1;       // one round, then give up (and cool down)
    punch_config.round_timeout = 1500ms;  // wide enough to see a session while it runs

    Node hub(listening_config());
    Node a(listening_config());
    Node b(listening_config());

    hub.add_subsystem(std::make_unique<Relay>(serving()));
    hub.add_subsystem(std::make_unique<HolePunch>());   // the hub carries the rendezvous

    a.add_subsystem(std::make_unique<Relay>(Relay::Config{}));
    auto* punch_a = a.add_subsystem(std::make_unique<HolePunch>(punch_config));

    // No HolePunch on b, deliberately: a's rendezvous is never answered, so a runs
    // its one round out and gives up — the only path that starts a cooldown, and the
    // path every real escalation takes.
    b.add_subsystem(std::make_unique<Relay>(Relay::Config{}));

    ASSERT_OK(hub.start());
    ASSERT_OK(a.start());
    ASSERT_OK(b.start());
    a.connect("127.0.0.1", hub.listen_port());
    b.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 2; }));
    // A punch needs an endpoint of its own to advertise, or it never starts a
    // session at all and never reaches the give-up this test is about.
    ASSERT_TRUE(wait_for([&] {
        return !a.nat_status().external_udp_endpoints().empty();
    })) << "no external datagram endpoint was learned from the hub";

    ASSERT_TRUE(punch_a->punch(b.local_id())) << "the punch never started";

    // Giving up hands b to the relay, and the circuit comes up. Waited on directly:
    // watching the session count drop to zero first would be watching the wrong
    // thing — give-up, escalation, circuit and the upgrade that follows all land
    // within a few milliseconds of each other, so a poll aimed at the gap between
    // them would just as likely consume the window this test is here to observe.
    ASSERT_TRUE(wait_for([&] { return relayed(a, b.local_id()); }))
        << "the punch gave up and no circuit took over";

    // Which is the moment the upgrade is asked for. It cannot succeed here — b has
    // no HolePunch to answer — but it must be ATTEMPTED, and any session standing
    // now is necessarily that attempt: the first one was erased before the
    // escalation that produced the circuit above. A session for b started after the
    // circuit is the whole difference between a fallback and a destination.
    EXPECT_TRUE(wait_for([&] { return punch_a->active_sessions() > 0; }, 5s))
        << "the circuit came up but the cooldown swallowed the upgrade punch";

    a.stop();
    b.stop();
    hub.stop();
}

// A leg that is not UDP — here B reaches the hub over TCP — leaves the relay
// nothing to forward datagrams over, and the circuit is the byte stream it has
// always been.
TEST(RelayE2E, ACircuitWithATcpLegIsAByteStream) {
    Trio trio(serving(), Relay::Config(), TransportKind::Udp, TransportKind::Tcp);

    std::atomic<int> received{0};
    trio.b.on("chat", [&](const Peer&, ByteView) { ++received; });

    ASSERT_TRUE(trio.start());
    ASSERT_EQ(transport_to(trio.hub, trio.b.local_id()), TransportKind::Tcp);
    ASSERT_EQ(transport_to(trio.hub, trio.a.local_id()), TransportKind::Udp);

    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return trio.a.peer(trio.b.local_id()).has_value(); }));
    EXPECT_TRUE(relayed(trio.a, trio.b.local_id()));
    EXPECT_EQ(trio.relay_hub->carried_circuits(), 1u);
    EXPECT_EQ(trio.relay_hub->forwarded_circuits(), 0u);

    trio.a.send(trio.b.local_id(), "chat", ByteView(std::string("down the stream")));
    EXPECT_TRUE(wait_for([&] { return received.load() == 1; }));
}

// What forwarding datagrams is for: a live message through the relay travels as
// it would on a direct path — end-to-end congestion control and loss recovery
// that see the whole path (and report it), deadlines that hold all the way.
TEST(RelayE2E, LiveMessagesCrossAForwardingRelayEndToEnd) {
    Trio trio;

    std::atomic<int> received{0};
    trio.b.on("video", [&](const Peer&, ByteView) { ++received; });
    // A path handler is what turns sampling on.
    trio.a.on_peer_path([](const Peer&, const PathStats&) {});

    ASSERT_TRUE(trio.start());
    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return trio.a.peer(trio.b.local_id()).has_value(); }));
    ASSERT_EQ(trio.relay_hub->forwarded_circuits(), 1u);

    constexpr int kFrames = 30;
    const std::string frame(20 * 1024, 'f');
    for (int i = 0; i < kFrames; ++i) {
        ASSERT_TRUE(trio.a.send(trio.b.local_id(), "video", ByteView(frame), SendOptions{500ms}));
        std::this_thread::sleep_for(5ms);
    }
    EXPECT_TRUE(wait_for([&] { return received.load() == kFrames; }, 5s))
        << received.load() << " of " << kFrames << " frames arrived";

    ASSERT_TRUE(wait_for([&] {
        const auto path = trio.a.path_stats(trio.b.local_id());
        return path && path->valid && path->srtt_us > 0 && path->live_sent == kFrames;
    }, 5s)) << "the relayed peer's path is not the datagram connection's";
}

// A circuit opened toward a target that never answers is given up on, at both the
// opener and the relay, rather than held until somebody notices.
TEST(RelayE2E, AnOpenNobodyAnswersIsGivenUp) {
    Node hub(listening_config());
    Node a(listening_config());
    Node target(listening_config());   // no Relay: it never answers

    Relay::Config ends;
    ends.open_timeout = 500ms;
    Relay* relay_hub = hub.add_subsystem(std::make_unique<Relay>(serving()));
    Relay* relay_a   = a.add_subsystem(std::make_unique<Relay>(ends));

    ASSERT_OK(hub.start());
    ASSERT_OK(a.start());
    ASSERT_OK(target.start());
    a.connect("127.0.0.1", hub.listen_port());
    target.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 2; }));

    ASSERT_TRUE(relay_a->connect_via_relay(target.local_id()));
    ASSERT_TRUE(wait_for([&] { return relay_hub->carried_circuits() == 1u; }));
    EXPECT_EQ(relay_a->circuits(), 1u);

    EXPECT_TRUE(wait_for([&] { return relay_a->circuits() == 0u; }, 5s))
        << "the opener held on to an open nobody answered";
    EXPECT_TRUE(wait_for([&] { return relay_hub->carried_circuits() == 0u; }, 5s))
        << "the relay was never told";
    EXPECT_EQ(relay_hub->forwarded_circuits(), 0u);

    a.stop();
    target.stop();
    hub.stop();
}

// A target that accepts without naming the connection id back — an older node —
// runs a byte stream, so the relay stops forwarding and tells the opener so.
TEST(RelayE2E, ATargetThatDoesNotTakeDatagramsGetsAByteStream) {
    Node hub(listening_config());
    Node a(listening_config());
    Node target(listening_config());   // speaks the relay wire by hand

    Relay* relay_hub = hub.add_subsystem(std::make_unique<Relay>(serving()));
    Relay* relay_a   = a.add_subsystem(std::make_unique<Relay>(Relay::Config()));

    constexpr uint8_t kOpIncoming = 2;
    constexpr uint8_t kOpAccept   = 3;
    std::atomic<uint32_t> incoming{0};
    std::atomic<size_t>   incoming_size{0};
    target.on(MessageType::Relay, [&](const Peer&, ByteView payload) {
        if (payload.size() < 6 || payload.data()[1] != kOpIncoming) return;
        incoming_size = payload.size();
        incoming = (uint32_t{payload.data()[2]} << 24) | (uint32_t{payload.data()[3]} << 16) |
                   (uint32_t{payload.data()[4]} << 8) | payload.data()[5];
    });

    ASSERT_OK(hub.start());
    ASSERT_OK(a.start());
    ASSERT_OK(target.start());
    a.connect("127.0.0.1", hub.listen_port());
    target.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 2; }));

    ASSERT_TRUE(relay_a->connect_via_relay(target.local_id()));
    ASSERT_TRUE(wait_for([&] { return incoming.load() != 0; }));
    // Both legs are UDP: the relay offered datagrams, under an id it named.
    EXPECT_EQ(incoming_size.load(), 6u + 32 + 4 + 8);
    EXPECT_EQ(relay_hub->forwarded_circuits(), 1u);

    Bytes accept = relay_message(kOpAccept, incoming.load());
    for (uint8_t b : {uint8_t{0}, uint8_t{1}, uint8_t{0}, uint8_t{0}}) accept.push_back(b);   // a 64 KiB window, and no id
    target.send(hub.local_id(), MessageType::Relay, ByteView(accept));

    EXPECT_TRUE(wait_for([&] { return relay_hub->forwarded_circuits() == 0u; }, 3s))
        << "the relay kept forwarding for a target that runs a stream";
    EXPECT_EQ(relay_hub->carried_circuits(), 1u);

    a.stop();
    target.stop();
    hub.stop();
}

// A relay may be told whom it carries — a room's member its fellow members, and
// nobody else. Asked for anyone else it says nothing to the probe and refuses
// the open, and it carries them once it may.
TEST(RelayE2E, ARelayCarriesOnlyWhomItMay) {
    auto allowed = std::make_shared<std::atomic<bool>>(false);
    Relay::Config hub = serving();
    hub.may_carry = [allowed](const PeerId&, const PeerId&) { return allowed->load(); };
    Relay::Config ends;
    ends.open_timeout = 500ms;
    ends.cooldown     = 0ms;
    Trio trio(hub, ends);
    ASSERT_TRUE(trio.start());

    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return trio.relay_a->attempts() == 0u; }, 5s));
    EXPECT_FALSE(trio.a.peer(trio.b.local_id()).has_value())
        << "carried between peers it was told not to";
    EXPECT_EQ(trio.relay_hub->carried_circuits(), 0u);

    allowed->store(true);
    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()));
    EXPECT_TRUE(wait_for([&] { return relayed(trio.a, trio.b.local_id()); }));
}

namespace {

/// A and B, and two relays of both: `forwarding` holds both over UDP, so it
/// forwards datagrams end to end; `streaming` holds B over TCP, so through it a
/// circuit is a byte stream.
struct TwoRelays {
    Node   forwarding{listening_config()};
    Node   streaming{listening_config(TransportKind::Tcp)};
    Node   a{listening_config()};
    Node   b{listening_config()};
    Relay* relay_forwarding = nullptr;
    Relay* relay_streaming  = nullptr;
    Relay* relay_a          = nullptr;

    explicit TwoRelays(Relay::Config a_config = Relay::Config(),
                       Relay::Config forwarding_config = serving()) {
        relay_forwarding = forwarding.add_subsystem(std::make_unique<Relay>(std::move(forwarding_config)));
        relay_streaming  = streaming.add_subsystem(std::make_unique<Relay>(serving()));
        relay_a          = a.add_subsystem(std::make_unique<Relay>(std::move(a_config)));
        b.add_subsystem(std::make_unique<Relay>(Relay::Config()));
    }

    bool start() {
        if (!forwarding.start() || !streaming.start() || !a.start() || !b.start()) return false;
        a.connect("127.0.0.1", forwarding.listen_port());
        a.connect("127.0.0.1", streaming.listen_port());
        b.connect("127.0.0.1", forwarding.listen_port());
        streaming.connect("127.0.0.1", b.listen_port());   // the streaming relay's TCP
        return wait_for([this] {
            return forwarding.peer_count() == 2 && streaming.peer_count() == 2 &&
                   relay_a->serves(forwarding.local_id()) &&
                   relay_a->serves(streaming.local_id());
        });
    }

    ~TwoRelays() {
        a.stop();
        b.stop();
        forwarding.stop();
        streaming.stop();
    }
};

} // namespace

// Of two relays that both hold the target, the one through which the circuit is
// an end-to-end datagram connection is taken, whichever answered first.
TEST(RelayE2E, ARelayThatForwardsDatagramsIsTakenFirst) {
    TwoRelays net;
    ASSERT_TRUE(net.start());
    ASSERT_EQ(transport_to(net.streaming, net.b.local_id()), TransportKind::Tcp);

    ASSERT_TRUE(net.relay_a->connect_via_relay(net.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return relayed(net.a, net.b.local_id()); }));
    EXPECT_EQ(net.relay_forwarding->forwarded_circuits(), 1u);
    EXPECT_EQ(net.relay_streaming->carried_circuits(), 0u);
}

// A relay whose leg to the target broke — a network that blocks it, say — would
// win every attempt and lose every circuit. The target lost through it, the next
// attempt goes through another relay of both, though this one would rank first.
TEST(RelayE2E, ARelayAPeerWasLostThroughComesLast) {
    TwoRelays net;
    ASSERT_TRUE(net.start());

    ASSERT_TRUE(net.relay_a->connect_via_relay(net.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return relayed(net.a, net.b.local_id()); }));
    ASSERT_EQ(net.relay_forwarding->carried_circuits(), 1u);

    // B's link to the relay breaks, and with it the circuit: A loses B.
    const auto leg = net.b.peer(net.forwarding.local_id());
    ASSERT_TRUE(leg.has_value());
    leg->disconnect();
    ASSERT_TRUE(wait_for([&] { return !net.a.peer(net.b.local_id()).has_value(); }))
        << "A never noticed the circuit end";

    // And comes back, the relay holding B again as before.
    net.b.connect("127.0.0.1", net.forwarding.listen_port());
    ASSERT_TRUE(wait_for([&] { return net.forwarding.peer_count() == 2; }));

    ASSERT_TRUE(net.relay_a->connect_via_relay(net.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return relayed(net.a, net.b.local_id()); }));
    EXPECT_EQ(net.relay_streaming->carried_circuits(), 1u)
        << "the attempt went back through the relay B was just lost through";
    EXPECT_EQ(net.relay_forwarding->carried_circuits(), 0u);
}

// A circuit the relay itself ended at its cap (max_circuit_duration) was not lost:
// no leg broke, and the relay does not come last for it — the next attempt takes
// it first again, as the one that forwards datagrams end to end.
TEST(RelayE2E, ACircuitEndedAtTheRelaysCapDoesNotCountAgainstIt) {
    Relay::Config capped = serving();
    capped.max_circuit_duration = std::chrono::seconds(1);
    TwoRelays net(Relay::Config(), std::move(capped));
    ASSERT_TRUE(net.start());

    ASSERT_TRUE(net.relay_a->connect_via_relay(net.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return relayed(net.a, net.b.local_id()); }));
    ASSERT_EQ(net.relay_forwarding->carried_circuits(), 1u);

    // The relay ends it at its cap, and A loses B with it.
    ASSERT_TRUE(wait_for([&] { return !net.a.peer(net.b.local_id()).has_value(); }))
        << "the relay never ended the circuit at its cap";
    ASSERT_TRUE(wait_for([&] { return net.relay_forwarding->carried_circuits() == 0u; }));

    ASSERT_TRUE(net.relay_a->connect_via_relay(net.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return relayed(net.a, net.b.local_id()); }));
    EXPECT_EQ(net.relay_forwarding->forwarded_circuits(), 1u)
        << "the relay was held to blame for its own cap";
    EXPECT_EQ(net.relay_streaming->carried_circuits(), 0u);
}

// It is our own link to the relay that went, not the relay's leg to the target:
// that is no reason to put the relay last, and the next attempt takes it first
// again — it forwards datagrams end to end.
TEST(RelayE2E, LosingOurOwnLinkToARelayDoesNotCountAgainstIt) {
    TwoRelays net;
    ASSERT_TRUE(net.start());

    ASSERT_TRUE(net.relay_a->connect_via_relay(net.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return relayed(net.a, net.b.local_id()); }));
    ASSERT_EQ(net.relay_forwarding->carried_circuits(), 1u);

    // A's own link to the relay goes, and the circuit with it.
    const auto link = net.a.peer(net.forwarding.local_id());
    ASSERT_TRUE(link.has_value());
    link->disconnect();
    ASSERT_TRUE(wait_for([&] { return !net.a.peer(net.b.local_id()).has_value(); }))
        << "A never noticed the circuit end";
    ASSERT_TRUE(wait_for([&] { return net.relay_forwarding->carried_circuits() == 0u; }));

    net.a.connect("127.0.0.1", net.forwarding.listen_port());
    ASSERT_TRUE(wait_for([&] {
        return net.forwarding.peer_count() == 2 && net.relay_a->serves(net.forwarding.local_id());
    }));

    ASSERT_TRUE(net.relay_a->connect_via_relay(net.b.local_id()));
    ASSERT_TRUE(wait_for([&] { return relayed(net.a, net.b.local_id()); }));
    EXPECT_EQ(net.relay_forwarding->carried_circuits(), 1u)
        << "the relay was held to blame for A's own link";
    EXPECT_EQ(net.relay_streaming->carried_circuits(), 0u);
}

// A relay the target was lost through comes last, but is still asked: with more
// peers than max_probes, none of which holds the target, it is the only way there
// and must not be the one the cut leaves out.
TEST(RelayE2E, ARelayAPeerWasLostThroughIsStillAsked) {
    Relay::Config ends;
    ends.max_probes = 2;
    Node   x{listening_config()};
    Node   decoy1{listening_config()};
    Node   decoy2{listening_config()};
    Node   a{listening_config()};
    Node   b{listening_config()};
    Relay* relay_x = x.add_subsystem(std::make_unique<Relay>(serving()));
    Relay* relay_1 = decoy1.add_subsystem(std::make_unique<Relay>(serving()));
    Relay* relay_2 = decoy2.add_subsystem(std::make_unique<Relay>(serving()));
    Relay* relay_a = a.add_subsystem(std::make_unique<Relay>(ends));
    b.add_subsystem(std::make_unique<Relay>(Relay::Config()));
    ASSERT_TRUE(x.start() && decoy1.start() && decoy2.start() && a.start() && b.start());

    // A knows only X at first, so the first circuit goes through it.
    a.connect("127.0.0.1", x.listen_port());
    b.connect("127.0.0.1", x.listen_port());
    ASSERT_TRUE(wait_for([&] { return x.peer_count() == 2 && relay_a->serves(x.local_id()); }));
    ASSERT_TRUE(relay_a->connect_via_relay(b.local_id()));
    ASSERT_TRUE(wait_for([&] { return relayed(a, b.local_id()); }));

    // B's link to X breaks, and A loses B through X.
    const auto leg = b.peer(x.local_id());
    ASSERT_TRUE(leg.has_value());
    leg->disconnect();
    ASSERT_TRUE(wait_for([&] { return !a.peer(b.local_id()).has_value(); }));
    b.connect("127.0.0.1", x.listen_port());
    ASSERT_TRUE(wait_for([&] { return x.peer_count() == 2; }));

    // Now A has more relays than it asks, and only X holds B.
    a.connect("127.0.0.1", decoy1.listen_port());
    a.connect("127.0.0.1", decoy2.listen_port());
    ASSERT_TRUE(wait_for([&] {
        return relay_a->serves(decoy1.local_id()) && relay_a->serves(decoy2.local_id());
    }));

    ASSERT_TRUE(relay_a->connect_via_relay(b.local_id()));
    EXPECT_TRUE(wait_for([&] { return relayed(a, b.local_id()); }))
        << "the relay the target was lost through was never asked";
    EXPECT_EQ(relay_x->carried_circuits(), 1u);
    EXPECT_EQ(relay_1->carried_circuits() + relay_2->carried_circuits(), 0u);

    a.stop();
    b.stop();
    decoy1.stop();
    decoy2.stop();
    x.stop();
}

// Of the two relays asked, one holds the target over TCP — a byte stream, not the
// best there could be — and the other does not hold it at all and says so. With
// nobody left to hear from there is nothing to wait for: the circuit opens at
// once, not after `settle`.
TEST(RelayE2E, WithEveryRelayHeardFromTheBestIsTakenAtOnce) {
    Relay::Config ends;
    ends.settle       = 30s;   // what the attempt would wait, were it to wait
    ends.open_timeout = 60s;
    Node   decoy{listening_config()};
    Node   streaming{listening_config(TransportKind::Tcp)};
    Node   a{listening_config()};
    Node   b{listening_config()};
    Relay* relay_decoy     = decoy.add_subsystem(std::make_unique<Relay>(serving()));
    Relay* relay_streaming = streaming.add_subsystem(std::make_unique<Relay>(serving()));
    Relay* relay_a         = a.add_subsystem(std::make_unique<Relay>(ends));
    b.add_subsystem(std::make_unique<Relay>(Relay::Config()));
    ASSERT_TRUE(decoy.start() && streaming.start() && a.start() && b.start());

    a.connect("127.0.0.1", decoy.listen_port());
    a.connect("127.0.0.1", streaming.listen_port());
    streaming.connect("127.0.0.1", b.listen_port());   // the streaming relay's TCP
    ASSERT_TRUE(wait_for([&] {
        return decoy.peer_count() == 1 && streaming.peer_count() == 2 &&
               relay_a->serves(decoy.local_id()) && relay_a->serves(streaming.local_id());
    }));
    ASSERT_EQ(transport_to(streaming, b.local_id()), TransportKind::Tcp);

    ASSERT_TRUE(relay_a->connect_via_relay(b.local_id()));
    EXPECT_TRUE(wait_for([&] { return relayed(a, b.local_id()); }, 10s))
        << "the attempt waited out settle with every relay asked heard from";
    EXPECT_EQ(relay_streaming->carried_circuits(), 1u);
    EXPECT_EQ(relay_decoy->carried_circuits(), 0u);

    a.stop();
    b.stop();
    decoy.stop();
    streaming.stop();
}

// Every relay asked says no: there is no answer still to come, and the attempt
// ends there rather than at its open_timeout.
TEST(RelayE2E, AnAttemptEveryRelayRefusesEndsAtOnce) {
    Relay::Config hub = serving();
    hub.may_carry = [](const PeerId&, const PeerId&) { return false; };
    Relay::Config ends;
    ends.open_timeout = 60s;
    Trio trio(hub, ends);
    ASSERT_TRUE(trio.start());

    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()));
    EXPECT_TRUE(wait_for([&] { return trio.relay_a->attempts() == 0u; }, 10s))
        << "the attempt went on with every relay asked having said no";
    EXPECT_FALSE(trio.a.peer(trio.b.local_id()).has_value());
    EXPECT_EQ(trio.relay_hub->carried_circuits(), 0u);
}

// Told not to carry a pair, a relay refuses the Open itself, not only the probe:
// a client that opens without asking first gets no circuit either.
TEST(RelayE2E, ARelayToldNotToCarryRefusesTheOpen) {
    Relay::Config config = serving();
    config.may_carry = [](const PeerId&, const PeerId&) { return false; };
    Node   hub(listening_config());
    Node   client(listening_config());
    Node   target(listening_config());
    Relay* relay_hub = hub.add_subsystem(std::make_unique<Relay>(config));

    Watcher watcher(client);   // no Relay subsystem: the test reads the wire itself
    ASSERT_TRUE(hub.start() && client.start() && target.start());
    client.connect("127.0.0.1", hub.listen_port());
    target.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 2; }));

    client.send(hub.local_id(), MessageType::Relay, ByteView(open_request(2, target.local_id())));
    ASSERT_TRUE(wait_for([&] { return watcher.deny_reason().has_value(); }, 5s))
        << "the relay neither carried nor refused the request";
    EXPECT_EQ(*watcher.deny_reason(), kDenyNotPermitted);
    EXPECT_EQ(relay_hub->carried_circuits(), 0u);

    client.stop();
    target.stop();
    hub.stop();
}

// A and B open to each other at once, each through a relay of its own, and the two
// circuits cross. The peer table keeps the one the smaller id opened (the other is
// held as a standby a while, then closed) — at the smaller id's end the circuit
// that came up first, and not the newer leg. Losing it counts against ITS relay:
// the next attempt goes through the other one.
TEST(RelayE2E, CrossingCircuitsCountALossAgainstTheRelayOfTheOneKept) {
    std::atomic<int> rerouted{0};   // outlives the nodes, whose handlers count here
    Node a{listening_config()};
    Node b{listening_config()};
    Node r1{listening_config()};   // carries what A opens, at first
    Node r2{listening_config()};   // carries what B opens, at first
    auto anyone = std::make_shared<std::atomic<bool>>(false);
    Relay::Config c1 = serving();
    c1.may_carry = [anyone, &a](const PeerId& from, const PeerId&) {
        return anyone->load() || from == a.local_id();
    };
    Relay::Config c2 = serving();
    c2.may_carry = [anyone, &b](const PeerId& from, const PeerId&) {
        return anyone->load() || from == b.local_id();
    };
    Relay* relay_r1 = r1.add_subsystem(std::make_unique<Relay>(c1));
    Relay* relay_r2 = r2.add_subsystem(std::make_unique<Relay>(c2));
    Relay* relay_a  = a.add_subsystem(std::make_unique<Relay>(Relay::Config()));
    Relay* relay_b  = b.add_subsystem(std::make_unique<Relay>(Relay::Config()));
    a.on_peer_rerouted([&rerouted](const Peer&) { ++rerouted; });
    b.on_peer_rerouted([&rerouted](const Peer&) { ++rerouted; });
    ASSERT_TRUE(r1.start() && r2.start() && a.start() && b.start());

    for (Node* end : {&a, &b}) {
        end->connect("127.0.0.1", r1.listen_port());
        end->connect("127.0.0.1", r2.listen_port());
    }
    ASSERT_TRUE(wait_for([&] {
        return r1.peer_count() == 2 && r2.peer_count() == 2 &&
               relay_a->serves(r1.local_id()) && relay_a->serves(r2.local_id()) &&
               relay_b->serves(r1.local_id()) && relay_b->serves(r2.local_id());
    }));

    ASSERT_TRUE(relay_a->connect_via_relay(b.local_id()));
    ASSERT_TRUE(relay_b->connect_via_relay(a.local_id()));
    // The crossing this test is about: at each end the circuit up second either
    // replaces the first (a reroute, counted) or is held as a standby — and where
    // both ends hold it, nobody closes it before its time, so it is there to be
    // seen. Whichever it is depends on the order they came up in.
    bool crossed = false;
    ASSERT_TRUE(wait_for([&] {
        crossed = crossed || rerouted.load() > 0 || a.standbys() > 0 || b.standbys() > 0;
        return crossed && relayed(a, b.local_id()) && relayed(b, a.local_id());
    })) << "the two circuits did not cross";

    // S opened the circuit kept, through its relay; L's is closed.
    const bool a_smaller = a.local_id() < b.local_id();
    Node&  s        = a_smaller ? a : b;
    Node&  l        = a_smaller ? b : a;
    Relay* relay_s  = a_smaller ? relay_a : relay_b;
    Relay* relay_l  = a_smaller ? relay_b : relay_a;
    Node&  kept     = a_smaller ? r1 : r2;
    Relay* kept_r   = a_smaller ? relay_r1 : relay_r2;
    Relay* other_r  = a_smaller ? relay_r2 : relay_r1;

    // From here on either relay carries anyone. The circuit not kept goes — a
    // standby past its time — so that losing the one kept is losing the peer.
    anyone->store(true);
    ASSERT_TRUE(wait_for([&] {
        return a.standbys() == 0 && b.standbys() == 0 && other_r->carried_circuits() == 0u;
    })) << "the standby was never closed";
    ASSERT_TRUE(relayed(s, l.local_id()));
    ASSERT_EQ(kept_r->carried_circuits(), 1u);

    // L's link to the kept relay breaks, and with it the circuit: S loses L.
    const auto leg = l.peer(kept.local_id());
    ASSERT_TRUE(leg.has_value());
    leg->disconnect();
    ASSERT_TRUE(wait_for([&] { return !s.peer(l.local_id()).has_value(); }))
        << "S never noticed the circuit end";
    ASSERT_TRUE(wait_for([&] { return kept_r->carried_circuits() == 0u; }));

    l.connect("127.0.0.1", kept.listen_port());
    ASSERT_TRUE(wait_for([&] {
        return kept.peer_count() == 2 && relay_l->serves(kept.local_id());
    }));

    // Both relays hold L over UDP again and would rank alike; the one L was lost
    // through comes last.
    ASSERT_TRUE(relay_s->connect_via_relay(l.local_id()));
    ASSERT_TRUE(wait_for([&] { return relayed(s, l.local_id()); }));
    EXPECT_EQ(other_r->carried_circuits(), 1u)
        << "the loss was held against the relay of the circuit not kept";
    EXPECT_EQ(kept_r->carried_circuits(), 0u);

    a.stop();
    b.stop();
    r1.stop();
    r2.stop();
}

// The wire format at the top of relay.cpp, byte for byte, between two peers that have no Relay
// of their own: what the relay says itself and what it passes on.
TEST(RelayE2E, TheWireFormatIsTheOneDocumented) {
    using namespace librats::test;
    Node hub(RawPeer::config());
    hub.add_subsystem(std::make_unique<Relay>(serving()));
    ASSERT_OK(hub.start());
    RawPeer a(MessageType::Relay), b(MessageType::Relay);
    a.connect(hub);
    b.connect(hub);
    EXPECT_EQ(a.next(), hex("01 0a 00000000")) << "Serving";
    EXPECT_EQ(b.next(), hex("01 0a 00000000")) << "Serving";

    a.send(hub, hex("01 08 00000000") + bytes_of(b.id()));
    EXPECT_EQ(a.next(), hex("01 09 00000000") + bytes_of(b.id()) + hex("01 ffff"))
        << "ProbeOk: datagrams, the round trip not known (no path samples)";
    a.send(hub, hex("01 08 00000000") + Bytes(32, 0x77));
    EXPECT_EQ(a.next(), hex("01 0b 00000000") + Bytes(32, 0x77)) << "ProbeNone";

    // A byte stream: no datagrams offered, so no connection id anywhere.
    a.send(hub, hex("01 01 00010002") + bytes_of(b.id()) + hex("00010203 00"));
    const Bytes incoming = b.next();
    const Bytes far_id = slice(incoming, 2, 4);
    EXPECT_EQ(incoming, hex("01 02") + far_id + bytes_of(a.id()) + hex("00010203")) << "Incoming";
    b.send(hub, hex("01 03") + far_id + hex("00040506"));
    EXPECT_EQ(a.next(), hex("01 03 00010002 00040506")) << "Accept";
    a.send(hub, hex("01 05 00010002") + ascii("abc"));
    EXPECT_EQ(b.next(), hex("01 05") + far_id + ascii("abc")) << "Data";
    b.send(hub, hex("01 06") + far_id + hex("00000003"));
    EXPECT_EQ(a.next(), hex("01 06 00010002 00000003")) << "Credit";
    a.send(hub, hex("01 07 00010002 00"));
    EXPECT_EQ(b.next(), hex("01 07") + far_id + hex("00")) << "Close";

    // Datagrams offered: the connection id the relay made up goes to the target and, echoed,
    // back to the opener.
    a.send(hub, hex("01 01 00010004") + bytes_of(b.id()) + hex("00010203 01"));
    const Bytes forwarded = b.next();
    ASSERT_EQ(forwarded.size(), 2u + 4u + 32u + 4u + 8u);
    const Bytes cid = slice(forwarded, 42, 8);
    EXPECT_EQ(cid[7] & 1, 0) << "the opener's half of the pair is the even one";
    b.send(hub, hex("01 03") + slice(forwarded, 2, 4) + hex("00040506") + cid);
    EXPECT_EQ(a.next(), hex("01 03 00010004 00040506") + cid);

    a.send(hub, hex("01 01 00010006") + Bytes(32, 0x77) + hex("00010203 00"));
    EXPECT_EQ(a.next(), hex("01 04 00010006 00")) << "Deny";
    hub.stop();
}

namespace {

/// A relay that is an answer to a probe and no more: what it says of the target,
/// how long it takes to, and whether it was then asked for a circuit.
struct SaysProbeOk {
    Node              node{listening_config()};
    std::atomic<int>  opened{0};
    std::thread       later;

    SaysProbeOk(uint8_t flags, uint16_t rtt_ms, std::chrono::milliseconds after = 0ms) {
        node.on(MessageType::Relay, [=, this](const Peer& peer, ByteView payload) {
            const Bytes msg(payload.begin(), payload.end());
            if (msg.size() < 2) return;
            if (msg[1] == kOpOpen) ++opened;
            if (msg[1] != kOpProbe) return;
            Bytes answer = msg;
            answer[1] = kOpProbeOk;
            answer.push_back(flags);
            answer.push_back(static_cast<uint8_t>(rtt_ms >> 8));
            answer.push_back(static_cast<uint8_t>(rtt_ms));
            later = std::thread([this, answer, after, to = peer.id()] {
                std::this_thread::sleep_for(after);
                node.send(to, MessageType::Relay, ByteView(answer));
            });
        });
    }
    ~SaysProbeOk() {
        if (later.joinable()) later.join();
        node.stop();
    }
};

/// Which of `one` and `two` a node that reaches both opens a circuit through.
void expect_opened(SaysProbeOk& taken, SaysProbeOk& passed_over) {
    Node a(listening_config());
    auto* relay = a.add_subsystem(std::make_unique<Relay>(Relay::Config()));
    ASSERT_TRUE(taken.node.start() && passed_over.node.start() && a.start());
    a.connect("127.0.0.1", taken.node.listen_port());
    a.connect("127.0.0.1", passed_over.node.listen_port());
    ASSERT_TRUE(wait_for([&] { return a.peer_count() == 2; }));
    std::array<uint8_t, PeerId::kSize> raw{7};
    ASSERT_TRUE(relay->connect_via_relay(*PeerId::from_bytes(ByteView(raw.data(), raw.size()))));
    EXPECT_TRUE(wait_for([&] { return taken.opened == 1; }, 5s));
    EXPECT_EQ(passed_over.opened, 0);
    a.stop();
}

} // namespace

// Of two relays, the one with the shorter whole way is taken: here to it and on
// from it to the target, not the one that answers first.
TEST(RelayE2E, TheRelayWithTheShortestWholeWayIsTaken) {
    SaysProbeOk near_us(1, /*rtt_ms=*/900);
    SaysProbeOk between(1, /*rtt_ms=*/20, /*after=*/60ms);
    expect_opened(between, near_us);
}

// Nor is a nearer one that has little room left, while another has.
TEST(RelayE2E, ABusyRelayIsTakenAfterOneWithRoom) {
    SaysProbeOk busy(1 | 2, /*rtt_ms=*/5);
    SaysProbeOk farther(1, /*rtt_ms=*/200, /*after=*/60ms);
    expect_opened(farther, busy);
}

// One that never answers holds nobody up longer than it could have mattered.
TEST(RelayE2E, ASilentRelayIsNotWaitedForPastTheBestsWholeWay) {
    SaysProbeOk answers(1, /*rtt_ms=*/50);
    Node silent(listening_config());
    Node a(listening_config());
    Relay::Config config;
    config.settle = 30s;
    config.tick   = 20ms;
    auto* relay = a.add_subsystem(std::make_unique<Relay>(config));
    ASSERT_TRUE(answers.node.start() && silent.start() && a.start());
    a.connect("127.0.0.1", answers.node.listen_port());
    a.connect("127.0.0.1", silent.listen_port());
    ASSERT_TRUE(wait_for([&] { return a.peer_count() == 2; }));
    std::array<uint8_t, PeerId::kSize> raw{7};
    ASSERT_TRUE(relay->connect_via_relay(*PeerId::from_bytes(ByteView(raw.data(), raw.size()))));
    EXPECT_TRUE(wait_for([&] { return answers.opened == 1; }, 5s));
    a.stop();
    silent.stop();
}

// At its rate over everything it carries — the application's own share of it
// included — a relay takes no more circuits; it says it is busy before that.
TEST(RelayE2E, ARelayAtItsWholeRateTakesNoMore) {
    std::atomic<uint64_t> forwarded{0};
    std::atomic<uint64_t> per_call{0};
    Relay::Config hub_config = serving();
    hub_config.max_carried_rate_bps = 8'000'000;
    hub_config.tick                 = 50ms;
    // What the application forwards, 50 ms at a time.
    hub_config.also_carried = [&] { return forwarded += per_call.load(); };
    Trio trio(hub_config);
    ASSERT_TRUE(trio.start());
    EXPECT_EQ(trio.relay_hub->carried_rate_bps(), 0u);

    per_call = 200'000;   // some 32 Mbit/s
    ASSERT_TRUE(wait_for([&] { return trio.relay_hub->carried_rate_bps() > 8'000'000; }, 10s));
    trio.a.send(trio.hub.local_id(), MessageType::Relay, ByteView(probe_request(trio.b.local_id())));
    EXPECT_TRUE(wait_for([&] { return trio.relay_hub->refused_circuits() == 1; }, 5s));

    per_call = 0;
    ASSERT_TRUE(wait_for([&] { return trio.relay_hub->carried_rate_bps() == 0; }, 10s));
    ASSERT_TRUE(trio.relay_a->connect_via_relay(trio.b.local_id()));
    EXPECT_TRUE(wait_for([&] { return relayed(trio.a, trio.b.local_id()); }));
}
