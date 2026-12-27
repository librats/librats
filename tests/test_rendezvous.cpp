#include <gtest/gtest.h>
#include "test_status.h"
#include "test_paths.h"
#include "udp_forwarder.h"

#include "librats/core/event_bus.h"
#include "librats/core/service_registry.h"
#include "librats/node/host_events.h"
#include "librats/node/node.h"
#include "librats/node/node_context.h"
#include "librats/subsystems/hole_punch_service.h"
#include "librats/subsystems/relay_service.h"
#include "librats/subsystems/rendezvous.h"
#include "librats/wire/frame.h"
#include "test_address.h"
#include "test_meddled_network.h"
#include "test_sockets.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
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

NodeConfig node_config(uint16_t port = 0) {
    NodeConfig c;
    c.bind_address = "127.0.0.1";
    c.listen_port  = port;
    c.protocol     = librats_test::test_protocol();
    return c;
}

Rendezvous::Config serving() {
    Rendezvous::Config c;
    c.serve = true;
    return c;
}

Rendezvous::Config meeting(const std::string& key, uint16_t server_port) {
    Rendezvous::Config c;
    c.keys = {key};
    if (server_port != 0) c.servers = {HostAddress{"127.0.0.1", server_port}};
    c.redial = 200ms;
    return c;
}

bool connected(Node& node, const Node& other) {
    return node.peer(other.local_id()).has_value();
}

// The wire, spelled out: [ver=1][op] — Hello is op 0; Register op 1: [32B key];
// Peers op 2 and Moved op 3: [count] × { [32B id][n] × { [ip_len][ip][u16 port] } };
// Servers op 4: [count] × { [ip_len][ip][u16 port] }.
constexpr uint8_t kOpRegister = 1;
constexpr uint8_t kOpPeers    = 2;
constexpr uint8_t kOpMoved    = 3;
constexpr uint8_t kOpServers  = 4;

Bytes hello() { return Bytes{1, 0}; }

Bytes register_message(const std::string& key) {
    Bytes out{1, kOpRegister};
    const Rendezvous::Key hashed = Rendezvous::key_of(key);
    out.insert(out.end(), hashed.begin(), hashed.end());
    return out;
}

Bytes peers_naming(const PeerId& id, std::array<uint8_t, 4> ip, uint16_t port,
                   uint8_t op = kOpPeers) {
    Bytes out{1, op, 1};
    const auto& raw = id.bytes();
    out.insert(out.end(), raw.begin(), raw.end());
    out.push_back(1);
    out.push_back(4);
    out.insert(out.end(), ip.begin(), ip.end());
    out.push_back(static_cast<uint8_t>(port >> 8));
    out.push_back(static_cast<uint8_t>(port));
    return out;
}

/// A Servers message naming loopback's `ports`.
Bytes servers_naming(const std::vector<uint16_t>& ports) {
    Bytes out{1, kOpServers, static_cast<uint8_t>(ports.size())};
    for (uint16_t port : ports) {
        out.insert(out.end(), {4, 127, 0, 0, 1});
        out.push_back(static_cast<uint8_t>(port >> 8));
        out.push_back(static_cast<uint8_t>(port));
    }
    return out;
}

/// The ports of loopback a Servers message names, in its order.
std::vector<uint16_t> ports_named(const Bytes& message) {
    std::vector<uint16_t> ports;
    if (message.size() < 3) return ports;
    for (size_t at = 3; at + 7 <= message.size(); at += 7)
        ports.push_back(static_cast<uint16_t>((message[at + 5] << 8) | message[at + 6]));
    std::sort(ports.begin(), ports.end());
    return ports;
}

/// What a node's Rendezvous was told of servers, by whom.
class ToldOfServers {
public:
    explicit ToldOfServers(Rendezvous& rendezvous) {
        rendezvous.on_servers([this](const PeerId& from, const std::vector<Address>& servers) {
            std::lock_guard<std::mutex> lock(mutex_);
            from_ = from;
            ports_.clear();
            for (const Address& at : servers) ports_.push_back(at.port);
            std::sort(ports_.begin(), ports_.end());
            ++times_;
        });
    }
    int times() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return times_;
    }
    /// The last told: by whom, and the ports of loopback named.
    std::pair<PeerId, std::vector<uint16_t>> last() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return {from_, ports_};
    }

private:
    mutable std::mutex    mutex_;
    int                   times_ = 0;
    PeerId                from_;
    std::vector<uint16_t> ports_;
};

/// A HolePunch or Relay stand-in that notes whom it was asked to reach.
class Recorder {
public:
    void note(const PeerId& target) {
        std::lock_guard<std::mutex> lock(mutex_);
        asked_.push_back(target);
    }
    std::vector<PeerId> asked() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return asked_;
    }

private:
    mutable std::mutex  mutex_;
    std::vector<PeerId> asked_;
};

class PunchRecorder final : public Subsystem, public HolePunchService, public Recorder {
public:
    void attach(NodeContext& ctx) override { ctx.services.provide<HolePunchService>(this); }
    Status start() override { return {}; }
    void stop() override {}
    Status punch(const PeerId& target) override {
        note(target);
        return {};
    }
};

class RelayRecorder final : public Subsystem, public RelayService, public Recorder {
public:
    void attach(NodeContext& ctx) override { ctx.services.provide<RelayService>(this); }
    Status start() override { return {}; }
    void stop() override {}
    Status connect_via_relay(const PeerId& target) override {
        note(target);
        return {};
    }
};

/// What a node without a Rendezvous of its own hears on the rendezvous wire.
class Heard {
public:
    explicit Heard(Node& node) {
        node.on(MessageType::Rendezvous, [this](const Peer&, ByteView payload) {
            std::lock_guard<std::mutex> lock(mutex_);
            seen_.emplace_back(payload.begin(), payload.end());
        });
    }
    size_t count(uint8_t op) const {
        std::lock_guard<std::mutex> lock(mutex_);
        return static_cast<size_t>(std::count_if(seen_.begin(), seen_.end(), [&](const Bytes& m) {
            return m.size() >= 2 && m[1] == op;
        }));
    }
    /// The last message of `op`, or an empty one.
    Bytes last(uint8_t op) const {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = seen_.rbegin(); it != seen_.rend(); ++it)
            if (it->size() >= 2 && (*it)[1] == op) return *it;
        return {};
    }

private:
    mutable std::mutex mutex_;
    std::vector<Bytes> seen_;
};

/// The first peer a Peers or Moved message names, and its first endpoint.
std::pair<PeerId, Address> first_named(const Bytes& message) {
    if (message.size() < 3 + PeerId::kSize + 1 + 1 + 4 + 2 || message[3 + PeerId::kSize + 1] != 4)
        return {};
    const uint8_t* id = message.data() + 3;
    const uint8_t* ip = id + PeerId::kSize + 2;
    const auto peer = PeerId::from_bytes(ByteView(id, PeerId::kSize));
    const auto address = IpAddress::v4(ip[0], ip[1], ip[2], ip[3]);
    return {*peer, Address{address, static_cast<uint16_t>((ip[4] << 8) | ip[5])}};
}

PeerId some_id(uint8_t first) {
    std::array<uint8_t, PeerId::kSize> raw{};
    raw[0] = first;
    return *PeerId::from_bytes(ByteView(raw.data(), raw.size()));
}

} // namespace

// Two that know a key meet through the server, and only they: one with another
// key is told of nobody.
// Peers register under SHA-256 of the key, so the value is what lets nodes of different
// versions meet. Computed with Python's hashlib.
TEST(Rendezvous, KeyIsTheSha256OfTheName) {
    const Rendezvous::Key expected = {
        0x11, 0x41, 0x1c, 0x02, 0x74, 0xc4, 0x3a, 0xa4, 0x52, 0xa6, 0x25, 0xe5, 0x55, 0xf1, 0x3f, 0x0e,
        0x39, 0x50, 0xd5, 0xc2, 0x89, 0x43, 0xfa, 0x94, 0xd3, 0x68, 0x6c, 0x8d, 0xee, 0xaa, 0xc3, 0xab};
    EXPECT_EQ(Rendezvous::key_of("librats"), expected);
}

TEST(Rendezvous, PeersOfOneKeyMeetThroughTheServerAndOnlyThey) {
    Node server(node_config());
    auto* rendezvous = server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());
    const uint16_t port = server.listen_port();

    Node a(node_config()), b(node_config()), c(node_config());
    auto* at_a = a.add_subsystem(std::make_unique<Rendezvous>(meeting("room", port)));
    b.add_subsystem(std::make_unique<Rendezvous>(meeting("room", port)));
    c.add_subsystem(std::make_unique<Rendezvous>(meeting("another room", port)));
    ASSERT_TRUE(a.start() && b.start() && c.start());

    EXPECT_TRUE(wait_for([&] { return connected(a, b) && connected(b, a); }));
    EXPECT_TRUE(wait_for([&] { return rendezvous->registrations() == 3; }));
    EXPECT_EQ(at_a->servers(), std::vector<PeerId>{server.local_id()});
    EXPECT_TRUE(at_a->is_server(server.local_id()));
    EXPECT_FALSE(at_a->is_server(b.local_id()));
    std::this_thread::sleep_for(300ms);
    EXPECT_EQ(c.peer_count(), 1u) << "told of peers of another key";

    c.stop();
    b.stop();
    a.stop();
    server.stop();
}

// Keys given as a node runs are registered at once: it meets those under the
// new one, and starting with none it meets nobody until given one.
TEST(Rendezvous, KeysGivenAsANodeRunsAreRegisteredAtOnce) {
    Node server(node_config());
    auto* rendezvous = server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());
    const uint16_t port = server.listen_port();

    Node a(node_config()), b(node_config()), c(node_config());
    Rendezvous::Config none = meeting("", port);
    none.keys.clear();
    none.refresh = 60s;  // nothing again but what set_keys() does
    auto* at_a = a.add_subsystem(std::make_unique<Rendezvous>(none));
    b.add_subsystem(std::make_unique<Rendezvous>(meeting("ann", port)));
    c.add_subsystem(std::make_unique<Rendezvous>(meeting("bob", port)));
    ASSERT_TRUE(a.start() && b.start() && c.start());
    ASSERT_TRUE(wait_for([&] { return at_a->servers().size() == 1; }));
    ASSERT_TRUE(wait_for([&] { return rendezvous->registrations() == 2; }));
    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(a.peer_count(), 1u) << "met under no key";

    at_a->set_keys({"ann"});
    EXPECT_TRUE(wait_for([&] { return connected(a, b); }));
    EXPECT_FALSE(connected(a, c));
    // Another as well: the one before kept, the new one registered.
    at_a->set_keys({"ann", "bob"});
    EXPECT_TRUE(wait_for([&] { return connected(a, c); }));
    EXPECT_TRUE(wait_for([&] { return rendezvous->registrations() == 4; }));

    c.stop();
    b.stop();
    a.stop();
    server.stop();
}

// A server of the config is known for one as it connects, before it says a
// word: in a connected handler, which runs before the subsystem's own.
TEST(Rendezvous, AServerOfTheConfigIsKnownAsItConnects) {
    Node server(node_config());
    server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());

    Node a(node_config());
    auto* rendezvous =
        a.add_subsystem(std::make_unique<Rendezvous>(meeting("room", server.listen_port())));
    std::atomic<int> known{-1};
    a.on_peer_connected([&](const Peer& peer) { known = rendezvous->is_server(peer.id()); });
    std::atomic<int> found{0};
    rendezvous->on_server_found([&](const PeerId&) { ++found; });
    ASSERT_OK(a.start());
    ASSERT_TRUE(wait_for([&] { return known.load() != -1; }));
    EXPECT_EQ(known.load(), 1);
    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(found.load(), 0) << "its Hello was news";
    a.stop();
    server.stop();
}

// A node that was given no server meets through one it is connected to all the
// same: the server says Hello, and the node says it found one.
TEST(Rendezvous, ANodeRegistersWithAServerItLearnsOfByItsHello) {
    Node server(node_config());
    server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());

    Node a(node_config()), b(node_config());
    auto* rendezvous = a.add_subsystem(std::make_unique<Rendezvous>(meeting("room", 0)));
    std::mutex mutex;
    std::vector<PeerId> found;
    rendezvous->on_server_found([&](const PeerId& peer) {
        std::lock_guard<std::mutex> lock(mutex);
        found.push_back(peer);
    });
    b.add_subsystem(std::make_unique<Rendezvous>(meeting("room", server.listen_port())));
    ASSERT_TRUE(a.start() && b.start());
    a.connect("127.0.0.1", server.listen_port());

    EXPECT_TRUE(wait_for([&] { return connected(a, b); }));
    {
        std::lock_guard<std::mutex> lock(mutex);
        EXPECT_EQ(found, std::vector<PeerId>{server.local_id()});
    }
    b.stop();
    a.stop();
    server.stop();
}

// A registration lasts while its connection does.
TEST(Rendezvous, ARegistrationEndsWithItsConnection) {
    Node server(node_config());
    auto* rendezvous = server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());
    Node a(node_config());
    a.add_subsystem(std::make_unique<Rendezvous>(meeting("room", server.listen_port())));
    ASSERT_OK(a.start());
    ASSERT_TRUE(wait_for([&] { return rendezvous->registrations() == 1; }));

    a.stop();
    EXPECT_TRUE(wait_for([&] { return rendezvous->registrations() == 0; }));
    server.stop();
}

// A server keeps so many peers under a key; one past them is answered all the
// same, but nobody else is told of it.
TEST(Rendezvous, AServerKeepsSoManyPeersUnderAKey) {
    Rendezvous::Config config = serving();
    config.max_peers_per_key = 2;
    Node server(node_config());
    auto* rendezvous = server.add_subsystem(std::make_unique<Rendezvous>(config));
    ASSERT_OK(server.start());
    const uint16_t port = server.listen_port();

    Node a(node_config()), b(node_config()), c(node_config());
    a.add_subsystem(std::make_unique<Rendezvous>(meeting("room", port)));
    b.add_subsystem(std::make_unique<Rendezvous>(meeting("room", port)));
    ASSERT_TRUE(a.start() && b.start());
    ASSERT_TRUE(wait_for([&] { return rendezvous->registrations() == 2 && connected(a, b); }));
    c.add_subsystem(std::make_unique<Rendezvous>(meeting("room", port)));
    ASSERT_OK(c.start());

    EXPECT_TRUE(wait_for([&] { return connected(c, a) && connected(c, b); }))
        << "the one past the cap was not answered";
    EXPECT_EQ(rendezvous->registrations(), 2u);
    c.stop();
    b.stop();
    a.stop();
    server.stop();
}

// A server keeps so many keys; one past them is kept nowhere, and counted. A key
// it has already takes another peer all the same.
TEST(Rendezvous, AServerFullOfKeysCountsThoseItTurnsDown) {
    Rendezvous::Config config = serving();
    config.max_keys = 1;
    Node server(node_config());
    auto* rendezvous = server.add_subsystem(std::make_unique<Rendezvous>(config));
    ASSERT_OK(server.start());
    const uint16_t port = server.listen_port();

    Node a(node_config()), b(node_config()), c(node_config());
    a.add_subsystem(std::make_unique<Rendezvous>(meeting("room", port)));
    ASSERT_OK(a.start());
    ASSERT_TRUE(wait_for([&] { return rendezvous->registrations() == 1; }));
    EXPECT_EQ(rendezvous->refused().registrations, 0u);

    b.add_subsystem(std::make_unique<Rendezvous>(meeting("another room", port)));
    ASSERT_OK(b.start());
    EXPECT_TRUE(wait_for([&] { return rendezvous->refused().registrations >= 1; }));
    EXPECT_EQ(rendezvous->registered_keys(), 1u);
    EXPECT_EQ(rendezvous->registrations(), 1u);

    c.add_subsystem(std::make_unique<Rendezvous>(meeting("room", port)));
    ASSERT_OK(c.start());
    EXPECT_TRUE(wait_for([&] { return rendezvous->registrations() == 2 && connected(a, c); }));
    EXPECT_EQ(rendezvous->registered_keys(), 1u);
    c.stop();
    b.stop();
    a.stop();
    server.stop();
}

/// A node met at a hand-made server, told of a peer nowhere anyone answers
/// (TEST-NET-1): who it asks to reach it, once the dials have had their time.
struct Unreached {
    Node server{node_config()};  // speaks the wire by hand
    Heard heard{server};
    Node a{node_config()};
    Rendezvous* rendezvous = nullptr;
    const PeerId nowhere = some_id(7);
    const Bytes told = peers_naming(nowhere, {192, 0, 2, 1}, 9);

    explicit Unreached(const std::function<void(Node&)>& attach,
                       const std::vector<std::string>& keys = {"room"}) {
        Rendezvous::Config config = meeting("room", 0);
        config.keys = keys;
        config.refresh = 300ms;
        config.punch_after = 300ms;
        rendezvous = a.add_subsystem(std::make_unique<Rendezvous>(config));
        attach(a);
    }
    bool start() {
        if (!server.start() || !a.start()) return false;
        a.connect("127.0.0.1", server.listen_port());
        return wait_for([&] { return server.peer_count() == 1; });
    }
    void hello() {
        const Bytes hi = ::hello();
        server.send(a.local_id(), MessageType::Rendezvous, ByteView(hi));
        wait_for([&] { return rendezvous->is_server(server.local_id()); });
    }
    void tell() { server.send(a.local_id(), MessageType::Rendezvous, ByteView(told)); }
    ~Unreached() {
        a.stop();
        server.stop();
    }
};

// One told of that the dials do not reach is handed to a relay, which punches
// on over its circuit — and only what a server said is acted on.
TEST(Rendezvous, APeerNotReachedByDialingIsRelayed) {
    PunchRecorder* punch = nullptr;
    RelayRecorder* relay = nullptr;
    Unreached test([&](Node& a) {
        punch = a.add_subsystem(std::make_unique<PunchRecorder>());
        relay = a.add_subsystem(std::make_unique<RelayRecorder>());
    });
    ASSERT_TRUE(test.start());

    test.tell();
    std::this_thread::sleep_for(800ms);
    EXPECT_TRUE(relay->asked().empty()) << "acted on a peer that never said Hello";

    test.hello();
    test.tell();
    EXPECT_TRUE(wait_for([&] { return !relay->asked().empty(); }, 5s));
    EXPECT_EQ(relay->asked(), std::vector<PeerId>{test.nowhere});
    EXPECT_TRUE(punch->asked().empty());
    EXPECT_EQ(test.rendezvous->handed_on(), 1u);
}

// Without a relay, a punch.
TEST(Rendezvous, WithoutARelayAPeerNotReachedIsPunched) {
    PunchRecorder* punch = nullptr;
    Unreached test([&](Node& a) { punch = a.add_subsystem(std::make_unique<PunchRecorder>()); });
    ASSERT_TRUE(test.start());
    test.hello();
    test.tell();
    EXPECT_TRUE(wait_for([&] { return !punch->asked().empty(); }, 5s));
    EXPECT_EQ(punch->asked(), std::vector<PeerId>{test.nowhere});
}

// A node that starts with neither a server nor a key does all the same once it
// has them: registers again, speaks to its servers when a link goes dead, and
// hands on whom its dials do not reach.
TEST(Rendezvous, ANodeGivenItsFirstKeyAsItRunsMeetsLikeAnyOther) {
    RelayRecorder* relay = nullptr;
    Unreached test([&](Node& a) { relay = a.add_subsystem(std::make_unique<RelayRecorder>()); }, {});
    ASSERT_TRUE(test.start());
    test.hello();
    test.rendezvous->set_keys({"room"});
    EXPECT_TRUE(wait_for([&] { return test.heard.count(kOpRegister) >= 3; }, 3s))
        << "registered once, and not again";
    test.tell();
    EXPECT_TRUE(wait_for([&] { return !relay->asked().empty(); }, 3s));
}

// Malformed or truncated messages are dropped, never acted on.
TEST(Rendezvous, IgnoresMalformedMessages) {
    Node server(node_config());
    auto* rendezvous = server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());
    Node a(node_config());
    ASSERT_OK(a.start());
    a.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return a.peer_count() == 1; }));

    const PeerId id = server.local_id();
    for (const Bytes& junk : {Bytes{}, Bytes{1}, Bytes{2, 1}, Bytes{1, 1, 0, 0}, Bytes{1, 9},
                              Bytes(40, 1)}) {
        a.send(id, MessageType::Rendezvous, ByteView(junk));
    }
    std::this_thread::sleep_for(300ms);
    EXPECT_EQ(rendezvous->registrations(), 0u);
    EXPECT_EQ(a.peer_count(), 1u);
    a.stop();
    server.stop();
}

// A server lost is dialed again, and registered with as it comes back.
TEST(Rendezvous, AServerLostIsDialedAgain) {
    auto server = std::make_unique<Node>(node_config());
    server->add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server->start());
    const uint16_t port = server->listen_port();

    Node a(node_config());
    auto* rendezvous = a.add_subsystem(std::make_unique<Rendezvous>(meeting("room", port)));
    ASSERT_OK(a.start());
    ASSERT_TRUE(wait_for([&] { return rendezvous->is_server(server->local_id()); }));

    server->stop();
    server = std::make_unique<Node>(node_config(port));
    auto* again = server->add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server->start());
    EXPECT_TRUE(wait_for([&] { return rendezvous->is_server(server->local_id()); }));
    EXPECT_TRUE(wait_for([&] { return again->registrations() == 1; }));
    a.stop();
    server->stop();
}

namespace {

/// The host's network changing, as a node's monitor would tell it.
class NetworkChange final : public Subsystem {
public:
    void attach(NodeContext& ctx) override { events_ = &ctx.events; }
    Status start() override { return {}; }
    void stop() override {}
    void happen() { events_->emit(NetworkChanged{}); }

private:
    EventBus* events_ = nullptr;
};

/// A port of loopback where nobody answers, until somebody does.
uint16_t free_port() {
    Node node(node_config());
    EXPECT_OK(node.start());
    const uint16_t port = node.listen_port();
    node.stop();
    return port;
}

} // namespace

// What kept a node from its servers may have been its own network: on another
// one it does not wait out the pause, which had grown to a minute.
TEST(Rendezvous, OnAnotherNetworkAServerIsDialedAtOnce) {
    const uint16_t port = free_port();
    std::atomic<int> failed{0};
    Node a(node_config());
    Rendezvous::Config config = meeting("room", port);
    config.redial = 60s;
    auto* rendezvous = a.add_subsystem(std::make_unique<Rendezvous>(config));
    auto* network = a.add_subsystem(std::make_unique<NetworkChange>());
    a.on_dial_failed([&](const Address&) { ++failed; });
    ASSERT_OK(a.start());
    ASSERT_TRUE(wait_for([&] { return failed > 0; }, 30s));

    Node server(node_config(port));
    server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());
    network->happen();
    EXPECT_TRUE(wait_for([&] { return rendezvous->is_server(server.local_id()); }, 5s));
    a.stop();
    server.stop();
}

// A run of the node begins with nothing of the last: no server counts as
// connected, and those of the config are dialed at once.
TEST(Rendezvous, ANodeStartedAgainStartsAfresh) {
    Node server(node_config());
    server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());
    Node a(node_config());
    Rendezvous::Config config = meeting("room", server.listen_port());
    config.redial = 60s;
    auto* rendezvous = a.add_subsystem(std::make_unique<Rendezvous>(config));
    ASSERT_OK(a.start());
    ASSERT_TRUE(wait_for([&] { return rendezvous->is_server(server.local_id()); }));

    a.stop();
    EXPECT_TRUE(rendezvous->servers().empty());
    EXPECT_FALSE(rendezvous->is_server(server.local_id()));
    ASSERT_OK(a.start());
    EXPECT_TRUE(wait_for([&] { return rendezvous->is_server(server.local_id()) && connected(a, server); }, 5s));
    a.stop();
    server.stop();
}

// ── A peer that moves ───────────────────────────────────────────────────────

// A peer the server sees move — its NAT gave it another port — is told of to
// the others under its key, at where it is now, and is told where they are: its
// links to them, which their NATs no longer let in, need both sides to dial.
TEST(Rendezvous, AServerTellsThoseAPeerMeetsWhereItMovedAndItWhereTheyAre) {
    Node server(node_config());
    server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());
    // Both register by hand, and keep what they are told.
    Node a(node_config()), b(node_config());
    Heard heard_a(a), heard_b(b);
    ASSERT_TRUE(a.start() && b.start());
    librats_test::UdpForwarder nat(server.listen_port());
    a.connect("127.0.0.1", nat.port());
    b.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.peer_count() == 2; }));
    const Bytes registering = register_message("room");
    a.send(server.local_id(), MessageType::Rendezvous, ByteView(registering));
    ASSERT_TRUE(wait_for([&] {
        return server.subsystem<Rendezvous>()->registrations() == 1;
    }));
    b.send(server.local_id(), MessageType::Rendezvous, ByteView(registering));
    ASSERT_TRUE(wait_for([&] { return heard_a.count(kOpPeers) == 1; })) << "A never told of B";
    EXPECT_EQ(heard_a.count(kOpMoved) + heard_b.count(kOpMoved), 0u);

    nat.move();
    const Address moved_to = nat.seen_at();
    const std::string nudge = "from the new port";
    a.send(server.local_id(), "nudge", ByteView(nudge));  // the server hears A from there

    ASSERT_TRUE(wait_for([&] { return heard_b.count(kOpMoved) == 1; }, 5s))
        << "B was never told A moved";
    EXPECT_EQ(first_named(heard_b.last(kOpMoved)), std::make_pair(a.local_id(), moved_to));
    ASSERT_TRUE(wait_for([&] { return heard_a.count(kOpMoved) == 1; }, 5s))
        << "A was never told where B is";
    EXPECT_EQ(first_named(heard_a.last(kOpMoved)).first, b.local_id());

    a.stop();
    b.stop();
    server.stop();
}

// Told of a peer that moved, a node dials it where it is now even though it is
// connected to it: its link to the peer needs this side's NAT open to there. One
// it is connected to, told of as on meeting (Peers), it leaves alone.
TEST(Rendezvous, APeerThatMovedIsDialedThoughConnected) {
    Unreached test([](Node&) {});
    Node b(node_config());
    ASSERT_OK(b.start());
    ASSERT_TRUE(test.start());
    test.hello();
    test.a.connect("127.0.0.1", b.listen_port());
    ASSERT_TRUE(wait_for([&] { return test.a.peer(b.local_id()).has_value(); }));

    test::UdpEnd elsewhere;
    const uint16_t port = elsewhere.port();
    const auto dialed = [&] {
        Address from;
        bool any = false;
        while (elsewhere.try_receive(from)) any = true;
        return any;
    };
    const Bytes met = peers_naming(b.local_id(), {127, 0, 0, 1}, port);
    test.server.send(test.a.local_id(), MessageType::Rendezvous, ByteView(met));
    std::this_thread::sleep_for(600ms);
    EXPECT_FALSE(dialed()) << "a peer connected and not moved was dialed";

    const Bytes moved = peers_naming(b.local_id(), {127, 0, 0, 1}, port, kOpMoved);
    test.server.send(test.a.local_id(), MessageType::Rendezvous, ByteView(moved));
    EXPECT_TRUE(wait_for([&] { return dialed(); }, 3s)) << "the peer that moved was not dialed";
    b.stop();
}

// Of two peers told of as moved, the one whose link still answers is reached; the
// one whose link has gone dead — neither side's NAT letting the other in any more
// — is handed to a relay, whose circuit then takes the dead link's place.
TEST(Rendezvous, OfPeersThatMovedOnlyOneWhoseLinkIsDeadIsRelayed) {
    RelayRecorder* relay = nullptr;
    Unreached test([&](Node& a) { relay = a.add_subsystem(std::make_unique<RelayRecorder>()); });
    Node alive(node_config()), dead(node_config());
    ASSERT_TRUE(alive.start() && dead.start());
    ASSERT_TRUE(test.start());
    test.hello();
    librats_test::UdpForwarder path(dead.listen_port());
    test.a.connect("127.0.0.1", alive.listen_port());
    test.a.connect("127.0.0.1", path.port());
    ASSERT_TRUE(wait_for([&] {
        return test.a.peer(alive.local_id()).has_value() && test.a.peer(dead.local_id()).has_value();
    }));

    path.cut();
    const auto speak = [&] {
        const std::string probe = "probe";
        test.a.send(alive.local_id(), "probe", ByteView(probe));
        test.a.send(dead.local_id(), "probe", ByteView(probe));
    };
    const auto speak_until = [&](auto pred, std::chrono::milliseconds timeout) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (!pred() && std::chrono::steady_clock::now() < deadline) {
            speak();
            std::this_thread::sleep_for(50ms);
        }
        return pred();
    };
    ASSERT_TRUE(speak_until([&] { return !test.a.answers(dead.local_id()); }, 5s));
    EXPECT_TRUE(test.a.answers(alive.local_id()));

    for (const PeerId& peer : {alive.local_id(), dead.local_id()}) {
        const Bytes moved = peers_naming(peer, {192, 0, 2, 1}, 9, kOpMoved);
        test.server.send(test.a.local_id(), MessageType::Rendezvous, ByteView(moved));
    }
    EXPECT_TRUE(speak_until([&] { return !relay->asked().empty(); }, 5s));
    speak_until([] { return false; }, 500ms);
    EXPECT_EQ(relay->asked(), std::vector<PeerId>{dead.local_id()});
    alive.stop();
    dead.stop();
}

// A peer can tell a server it moved only by speaking to it, which one keeping
// quiet with the server does not do for a while. So a node whose link to a peer
// goes dead — which a move on either side does — registers again at once.
TEST(Rendezvous, ALinkGoneDeadHasTheServersSpokenToAtOnce) {
    Node server(node_config());
    Heard heard(server);
    Node a(node_config());
    Rendezvous::Config config = meeting("room", 0);
    config.keys.clear();  // given below: no different from one of the config
    auto* rendezvous = a.add_subsystem(std::make_unique<Rendezvous>(config));
    Node b(node_config());
    ASSERT_TRUE(server.start() && a.start() && b.start());
    rendezvous->set_keys({"room"});
    a.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.peer_count() == 1; }));
    const Bytes hi = hello();
    server.send(a.local_id(), MessageType::Rendezvous, ByteView(hi));
    ASSERT_TRUE(wait_for([&] { return heard.count(kOpRegister) == 1; }));

    librats_test::UdpForwarder path(b.listen_port());
    a.connect("127.0.0.1", path.port());
    ASSERT_TRUE(wait_for([&] { return a.peer(b.local_id()).has_value(); }));
    path.cut();
    const std::string probe = "probe";
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (heard.count(kOpRegister) == 1 && std::chrono::steady_clock::now() < deadline) {
        a.send(b.local_id(), "probe", ByteView(probe));
        std::this_thread::sleep_for(50ms);
    }
    EXPECT_EQ(heard.count(kOpRegister), 2u) << "not registered again on a link gone dead";
    a.stop();
    b.stop();
    server.stop();
}

// Servers that met say Hello to each other, and each tells a peer of the others
// it is connected to, where they are dialed: as the peer connects, and again as
// it registers once another has come.
TEST(Rendezvous, AServerTellsAPeerOfTheOtherServersAndOfOneThatCame) {
    Node first(node_config()), second(node_config()), third(node_config());
    for (Node* server : {&first, &second, &third})
        server->add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_TRUE(first.start() && second.start() && third.start());
    second.connect("127.0.0.1", first.listen_port());
    ASSERT_TRUE(wait_for([&] { return first.peer_count() == 1; }));

    Node a(node_config());
    Rendezvous::Config config = meeting("room", first.listen_port());
    config.refresh = 200ms;
    auto* rendezvous = a.add_subsystem(std::make_unique<Rendezvous>(config));
    ToldOfServers told(*rendezvous);
    ASSERT_OK(a.start());
    ASSERT_TRUE(wait_for([&] { return told.times() == 1; }));
    EXPECT_EQ(told.last().first, first.local_id());
    EXPECT_EQ(told.last().second, std::vector<uint16_t>{second.listen_port()});

    first.connect("127.0.0.1", third.listen_port());
    ASSERT_TRUE(wait_for([&] { return told.times() == 2; }, 5s))
        << "not told of a server that came";
    std::vector<uint16_t> both{second.listen_port(), third.listen_port()};
    std::sort(both.begin(), both.end());
    EXPECT_EQ(told.last().second, both);
    std::this_thread::sleep_for(600ms);  // three registrations more
    EXPECT_EQ(told.times(), 2) << "told again with nothing new";

    a.stop();
    third.stop();
    second.stop();
    first.stop();
}

// What a peer is told of servers, it is told by a server alone, and a server
// tells one peer nothing of itself: a server is no server of its own.
TEST(Rendezvous, ServersAreHeardOfFromAServerAlone) {
    Node server(node_config());
    server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    Node a(node_config());
    auto* rendezvous = a.add_subsystem(std::make_unique<Rendezvous>(meeting("room", 0)));
    ToldOfServers told(*rendezvous);
    Node stranger(node_config());
    ASSERT_TRUE(server.start() && a.start() && stranger.start());

    stranger.connect("127.0.0.1", a.listen_port());
    ASSERT_TRUE(wait_for([&] { return stranger.peer_count() == 1; }));
    const Bytes named = servers_naming({1000, 1001});
    stranger.send(a.local_id(), MessageType::Rendezvous, ByteView(named));
    for (const Bytes& junk : {Bytes{1, kOpServers}, Bytes{1, kOpServers, 2, 4, 127, 0, 0, 1},
                              Bytes{1, kOpServers, 1, 5, 127, 0, 0, 1, 0, 0}})
        stranger.send(a.local_id(), MessageType::Rendezvous, ByteView(junk));
    std::this_thread::sleep_for(300ms);
    EXPECT_EQ(told.times(), 0) << "told of servers by one that is none";

    a.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return rendezvous->is_server(server.local_id()); }));
    std::this_thread::sleep_for(300ms);
    EXPECT_EQ(told.times(), 0) << "a server with no other told of something";

    // Told by hand, as a server it said Hello: heard.
    Node hand_made(node_config());
    ASSERT_OK(hand_made.start());
    hand_made.connect("127.0.0.1", a.listen_port());
    ASSERT_TRUE(wait_for([&] { return hand_made.peer_count() == 1; }));
    const Bytes hi = hello();
    hand_made.send(a.local_id(), MessageType::Rendezvous, ByteView(hi));
    hand_made.send(a.local_id(), MessageType::Rendezvous, ByteView(named));
    ASSERT_TRUE(wait_for([&] { return told.times() == 1; }));
    EXPECT_EQ(told.last().first, hand_made.local_id());
    EXPECT_EQ(told.last().second, (std::vector<uint16_t>{1000, 1001}));

    hand_made.stop();
    stranger.stop();
    a.stop();
    server.stop();
}

// A server tells each peer of the others once — again only when one comes —
// and never of the peer itself, a server among its peers as well.
TEST(Rendezvous, AServerTellsAPeerOfTheServersOnceAndNeverOfItself) {
    Node first(node_config()), second(node_config());
    for (Node* server : {&first, &second})
        server->add_subsystem(std::make_unique<Rendezvous>(serving()));
    Node a(node_config());  // speaks the wire by hand
    Heard heard(a);
    ASSERT_TRUE(first.start() && second.start() && a.start());
    second.connect("127.0.0.1", first.listen_port());
    ASSERT_TRUE(wait_for([&] { return first.peer_count() == 1; }));

    a.connect("127.0.0.1", first.listen_port());
    ASSERT_TRUE(wait_for([&] { return heard.count(kOpServers) == 1; }));
    EXPECT_EQ(ports_named(heard.last(kOpServers)), std::vector<uint16_t>{second.listen_port()});
    const Bytes registering = register_message("room");
    const auto register_thrice = [&] {
        for (int i = 0; i < 3; ++i) {
            a.send(first.local_id(), MessageType::Rendezvous, ByteView(registering));
            std::this_thread::sleep_for(50ms);
        }
        std::this_thread::sleep_for(200ms);
    };
    register_thrice();
    EXPECT_EQ(heard.count(kOpServers), 1u) << "told again with nothing new";

    // It says Hello: a server come, which it is told of no more than the others.
    const Bytes hi = hello();
    a.send(first.local_id(), MessageType::Rendezvous, ByteView(hi));
    register_thrice();
    EXPECT_EQ(heard.count(kOpServers), 2u);
    EXPECT_EQ(ports_named(heard.last(kOpServers)), std::vector<uint16_t>{second.listen_port()});

    a.stop();
    second.stop();
    first.stop();
}

// Every node under a key picks the same servers of those it knows, whatever
// their order; the keys spread over the servers; a host is one server however
// many ports it has.
TEST(Rendezvous, ChoosesTheSameServersOfThoseKnownWhateverTheirOrder) {
    const std::vector<Address> servers{make_address("192.0.2.1", 7700), make_address("192.0.2.2", 7700),
                                       make_address("192.0.2.3", 7700), make_address("2001:db8::4", 7700)};
    std::vector<Address> reversed(servers.rbegin(), servers.rend());
    std::map<std::string, int> first;
    for (int i = 0; i < 200; ++i) {
        const Rendezvous::Key key = Rendezvous::key_of("room " + std::to_string(i));
        const std::vector<Address> chosen = Rendezvous::choose(key, servers, 2);
        ASSERT_EQ(chosen.size(), 2u);
        EXPECT_EQ(Rendezvous::choose(key, reversed, 2), chosen);
        EXPECT_EQ(Rendezvous::choose(key, servers, 1), std::vector<Address>{chosen.front()});
        EXPECT_EQ(Rendezvous::choose(key, servers, 9).size(), servers.size());
        ++first[chosen.front().to_string()];
    }
    ASSERT_EQ(first.size(), servers.size()) << "a server never chosen first";
    for (const auto& [server, times] : first)
        EXPECT_TRUE(times > 20 && times < 80) << server << " first " << times << " of 200";

    const Rendezvous::Key key = Rendezvous::key_of("room");
    const std::vector<Address> one_host{make_address("192.0.2.9", 7700), make_address("192.0.2.9", 7701)};
    EXPECT_EQ(Rendezvous::choose(key, one_host, 2), std::vector<Address>{one_host.front()});
    EXPECT_TRUE(Rendezvous::choose(key, {}, 2).empty());
}

// Two whose lists differ in fewer servers each than they choose share the
// first of those both know: every key, they meet.
TEST(Rendezvous, TwoWhoseListsDifferInPartChooseOneServerAlike) {
    const Address only_a = make_address("192.0.2.1", 7700), only_b = make_address("192.0.2.4", 7700);
    const std::vector<Address> both{make_address("192.0.2.2", 7700), make_address("192.0.2.3", 7700)};
    std::vector<Address> a{only_a}, b{only_b};
    a.insert(a.end(), both.begin(), both.end());
    b.insert(b.end(), both.begin(), both.end());
    for (int i = 0; i < 200; ++i) {
        const Rendezvous::Key key = Rendezvous::key_of("room " + std::to_string(i));
        const std::vector<Address> at_a = Rendezvous::choose(key, a, 2);
        const std::vector<Address> at_b = Rendezvous::choose(key, b, 2);
        const Address best_both = Rendezvous::choose(key, both, 1).front();
        EXPECT_NE(std::find(at_a.begin(), at_a.end(), best_both), at_a.end());
        EXPECT_NE(std::find(at_b.begin(), at_b.end(), best_both), at_b.end());
    }
}

// Nodes given servers to choose from meet at the ones they chose. On loopback
// every server has one IP, so is one host: the first each was given is the
// one chosen, and nodes given the same first meet there, and there alone.
TEST(Rendezvous, NodesMeetAtTheServersTheyChoseOfThoseTheyKnow) {
    std::vector<std::unique_ptr<Node>> servers;
    std::vector<Rendezvous*> serving_at;
    std::vector<HostAddress> at;
    for (int i = 0; i < 3; ++i) {
        servers.push_back(std::make_unique<Node>(node_config()));
        serving_at.push_back(servers.back()->add_subsystem(std::make_unique<Rendezvous>(serving())));
        ASSERT_OK(servers.back()->start());
        at.emplace_back("127.0.0.1", servers.back()->listen_port());
    }
    const auto knowing = [&](std::vector<HostAddress> candidates) {
        Rendezvous::Config config = meeting("room", 0);
        config.candidates = std::move(candidates);
        config.choose = 2;
        return config;
    };
    Node a(node_config()), b(node_config());
    auto* at_a = a.add_subsystem(std::make_unique<Rendezvous>(knowing({at[1], at[0], at[2]})));
    b.add_subsystem(std::make_unique<Rendezvous>(knowing({at[1], at[2]})));
    ASSERT_TRUE(a.start() && b.start());
    EXPECT_TRUE(wait_for([&] { return connected(a, b); }));
    EXPECT_EQ(at_a->chosen(), std::vector<Address>{make_address("127.0.0.1", at[1].port)});
    EXPECT_EQ(at_a->servers(), std::vector<PeerId>{servers[1]->local_id()});
    EXPECT_EQ(serving_at[1]->registrations(), 2u);
    EXPECT_EQ(servers[0]->peer_count() + servers[2]->peer_count(), 0u) << "dialed one not chosen";
    b.stop();
    a.stop();
    for (auto& server : servers) server->stop();
}

namespace {

/// A node met at the server at `port` under no key, watching `watched`.
Rendezvous::Config watching(const std::vector<std::string>& watched, uint16_t port) {
    Rendezvous::Config c = meeting("", port);
    c.keys.clear();
    c.watched = watched;
    return c;
}

/// What a Rendezvous's on_watched() said, key by key: the last count.
class Watched {
public:
    explicit Watched(Rendezvous& rendezvous) {
        rendezvous.on_watched([this](const std::string& key, size_t n) {
            std::lock_guard<std::mutex> lock(mutex_);
            last_[key] = n;
            ++times_;
        });
    }
    std::optional<size_t> last(const std::string& key) const {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = last_.find(key);
        if (it == last_.end()) return std::nullopt;
        return it->second;
    }
    int times() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return times_;
    }

private:
    mutable std::mutex            mutex_;
    std::map<std::string, size_t> last_;
    int                           times_ = 0;
};

} // namespace

// A watcher is told as peers register under a key and as they are gone — how
// many, and nothing more: it meets none of them.
TEST(Rendezvous, AWatcherIsToldAsAKeyIsRegisteredAndAsItsPeersGo) {
    Node server(node_config());
    auto* rendezvous = server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());
    const uint16_t port = server.listen_port();

    Node w(node_config());
    auto* at_w = w.add_subsystem(std::make_unique<Rendezvous>(watching({"ann"}, port)));
    Watched told(*at_w);
    ASSERT_OK(w.start());
    ASSERT_TRUE(wait_for([&] { return rendezvous->watches() == 1; }));
    EXPECT_EQ(at_w->registered("ann"), 0u);

    Node a(node_config()), b(node_config());
    a.add_subsystem(std::make_unique<Rendezvous>(meeting("ann", port)));
    b.add_subsystem(std::make_unique<Rendezvous>(meeting("ann", port)));
    ASSERT_OK(a.start());
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 1; }));
    EXPECT_EQ(told.last("ann"), std::optional<size_t>(1));
    ASSERT_OK(b.start());
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 2; }));

    b.stop();
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 1; }));
    a.stop();
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 0; }));
    EXPECT_EQ(told.last("ann"), std::optional<size_t>(0));
    EXPECT_EQ(w.peer_count(), 1u) << "met those under the key watched";

    w.stop();
    EXPECT_TRUE(wait_for([&] { return rendezvous->watches() == 0; }));
    server.stop();
}

// A key left out of set_keys() is taken back at the server: its watchers are
// told, and nobody is introduced under it any more.
TEST(Rendezvous, AKeyLeftOutIsTakenBack) {
    Node server(node_config());
    auto* rendezvous = server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());
    const uint16_t port = server.listen_port();

    Node w(node_config()), a(node_config()), c(node_config());
    auto* at_w = w.add_subsystem(std::make_unique<Rendezvous>(watching({"ann"}, port)));
    Rendezvous::Config both = meeting("ann", port);
    both.keys = {"ann", "bob"};
    both.refresh = 60s;
    auto* at_a = a.add_subsystem(std::make_unique<Rendezvous>(both));
    ASSERT_TRUE(w.start() && a.start());
    ASSERT_TRUE(wait_for([&] { return at_w->registered("ann") == 1; }));
    ASSERT_EQ(rendezvous->registrations(), 2u);

    at_a->set_keys({"bob"});
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 0; }));
    EXPECT_TRUE(wait_for([&] { return rendezvous->registrations() == 1; }));
    c.add_subsystem(std::make_unique<Rendezvous>(meeting("ann", port)));
    ASSERT_OK(c.start());
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 1; }));
    std::this_thread::sleep_for(300ms);
    EXPECT_FALSE(connected(c, a)) << "introduced under a key taken back";

    c.stop();
    a.stop();
    w.stop();
    server.stop();
}

// What is watched is replaced whole; one no longer watched is not told of, and
// a watcher under the key itself is not counted.
TEST(Rendezvous, WatchedKeysAreReplacedWholeAndTheWatcherIsNotCounted) {
    Node server(node_config());
    auto* rendezvous = server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());
    const uint16_t port = server.listen_port();

    Node w(node_config()), a(node_config()), b(node_config());
    Rendezvous::Config config = watching({"ann", "bob"}, port);
    config.keys = {"ann"};
    auto* at_w = w.add_subsystem(std::make_unique<Rendezvous>(config));
    Watched told(*at_w);
    ASSERT_OK(w.start());
    ASSERT_TRUE(wait_for(
        [&] { return rendezvous->watches() == 2 && rendezvous->registrations() == 1; }));
    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(at_w->registered("ann"), 0u) << "counted itself";

    a.add_subsystem(std::make_unique<Rendezvous>(meeting("ann", port)));
    ASSERT_OK(a.start());
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 1; }));

    at_w->set_watched({"bob"});
    EXPECT_TRUE(wait_for([&] { return rendezvous->watches() == 1; }));
    EXPECT_EQ(at_w->registered("ann"), 0u);
    const int times = told.times();
    a.stop();
    b.add_subsystem(std::make_unique<Rendezvous>(meeting("bob", port)));
    ASSERT_OK(b.start());
    EXPECT_TRUE(wait_for([&] { return at_w->registered("bob") == 1; }));
    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(told.times(), times + 1) << "told of a key no longer watched";

    at_w->set_watched({});
    EXPECT_TRUE(wait_for([&] { return rendezvous->watches() == 0; }));

    b.stop();
    w.stop();
    server.stop();
}

// A server lost counts no longer: its watchers are told so.
TEST(Rendezvous, AServerLostCountsNoLonger) {
    Node server(node_config());
    server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());
    const uint16_t port = server.listen_port();

    Node w(node_config()), a(node_config());
    auto* at_w = w.add_subsystem(std::make_unique<Rendezvous>(watching({"ann"}, port)));
    Watched told(*at_w);
    a.add_subsystem(std::make_unique<Rendezvous>(meeting("ann", port)));
    ASSERT_TRUE(w.start() && a.start());
    ASSERT_TRUE(wait_for([&] { return at_w->registered("ann") == 1; }));

    server.stop();
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 0; }));
    EXPECT_EQ(told.last("ann"), std::optional<size_t>(0));
    a.stop();
    w.stop();
}

// A server keeps so many watches of a peer, and so many watchers of a key.
TEST(Rendezvous, AServerKeepsSoManyWatches) {
    Rendezvous::Config config = serving();
    config.max_watches_per_peer = 2;
    config.max_watchers_per_key = 1;
    Node server(node_config());
    auto* rendezvous = server.add_subsystem(std::make_unique<Rendezvous>(config));
    ASSERT_OK(server.start());
    const uint16_t port = server.listen_port();

    Node w(node_config()), v(node_config());
    w.add_subsystem(std::make_unique<Rendezvous>(watching({"ann", "bob", "cat"}, port)));
    ASSERT_OK(w.start());
    ASSERT_TRUE(wait_for([&] { return rendezvous->watches() == 2; }));
    v.add_subsystem(std::make_unique<Rendezvous>(watching({"ann", "dan"}, port)));
    ASSERT_OK(v.start());
    EXPECT_TRUE(wait_for([&] { return rendezvous->watches() == 3; })) << "dan alone of the second";
    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(rendezvous->watches(), 3u);
    EXPECT_GE(rendezvous->refused().watches, 2u) << "cat of the first, ann of the second";
    EXPECT_EQ(rendezvous->refused().registrations, 0u);

    v.stop();
    w.stop();
    server.stop();
}

// Malformed watches are dropped.
TEST(Rendezvous, IgnoresMalformedWatches) {
    Node server(node_config());
    auto* rendezvous = server.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_OK(server.start());
    Node a(node_config());
    ASSERT_OK(a.start());
    a.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return a.peer_count() == 1; }));
    const PeerId to = server.local_id();
    const Rendezvous::Key key = Rendezvous::key_of("ann");
    Bytes short_one{1, 5, 0, 2};  // says two, names one
    short_one.insert(short_one.end(), key.begin(), key.end());
    a.send(to, MessageType::Rendezvous, ByteView(short_one));
    const Bytes too_many{1, 5, 0xFF, 0xFF};
    a.send(to, MessageType::Rendezvous, ByteView(too_many));
    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(rendezvous->watches(), 0u);
    Bytes good{1, 5, 0, 1};
    good.insert(good.end(), key.begin(), key.end());
    a.send(to, MessageType::Rendezvous, ByteView(good));
    EXPECT_TRUE(wait_for([&] { return rendezvous->watches() == 1; }));
    a.stop();
    server.stop();
}

// A list watched changed faster than a server's budget allows is told again at
// the refresh: the server ends up with the last.
TEST(Rendezvous, AWatchPastTheBudgetIsToldAgain) {
    Rendezvous::Config config = serving();
    config.watch_budget = 1;
    Node server(node_config());
    auto* rendezvous = server.add_subsystem(std::make_unique<Rendezvous>(config));
    ASSERT_OK(server.start());
    const uint16_t port = server.listen_port();

    Node w(node_config());
    Rendezvous::Config watcher = watching({"ann"}, port);
    watcher.refresh = 1500ms;  // past the server's window of a second
    auto* at_w = w.add_subsystem(std::make_unique<Rendezvous>(watcher));
    ASSERT_OK(w.start());
    ASSERT_TRUE(wait_for([&] { return rendezvous->watches() == 1; }));
    at_w->set_watched({"ann", "bob"});  // in the same window: dropped
    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(rendezvous->watches(), 1u);
    EXPECT_TRUE(wait_for([&] { return rendezvous->watches() == 2; }, 5s));
    w.stop();
    server.stop();
}

// ── A network of servers ─────────────────────────────────────────────────────

namespace {

/// Servers of one network on loopback, each told of the others once all listen.
struct Network {
    std::vector<std::unique_ptr<Node>> nodes;
    std::vector<Rendezvous*>           servers;

    explicit Network(size_t count, Rendezvous::Config config = serving()) {
        config.redial = 200ms;
        for (size_t i = 0; i < count; ++i) {
            nodes.push_back(std::make_unique<Node>(node_config()));
            servers.push_back(nodes.back()->add_subsystem(std::make_unique<Rendezvous>(config)));
        }
    }
    /// Whether every one is up and connected to every other.
    bool start() {
        for (auto& node : nodes)
            if (!node->start()) return false;
        for (Rendezvous* server : servers) server->set_network(list());
        return wait_for([&] {
            return std::all_of(nodes.begin(), nodes.end(),
                               [&](const auto& node) { return node->peer_count() == nodes.size() - 1; });
        });
    }
    Rendezvous::Server at(size_t i) const {
        return {nodes[i]->local_id(), {HostAddress{"127.0.0.1", nodes[i]->listen_port()}}};
    }
    std::vector<Rendezvous::Server> list() const {
        std::vector<Rendezvous::Server> all;
        for (size_t i = 0; i < nodes.size(); ++i) all.push_back(at(i));
        return all;
    }
    ~Network() {
        for (auto& node : nodes) node->stop();
    }
};

/// A client of `servers`, met under `keys`.
Rendezvous::Config client_of(std::vector<Rendezvous::Server> servers, std::vector<std::string> keys = {}) {
    Rendezvous::Config c;
    c.network = std::move(servers);
    c.keys    = std::move(keys);
    c.redial  = 200ms;
    return c;
}

size_t connected_servers(const Rendezvous& rendezvous) {
    const auto states = rendezvous.network();
    return static_cast<size_t>(
        std::count_if(states.begin(), states.end(), [](const auto& s) { return s.connected; }));
}

/// An At message: `peer` is at `server`.
Bytes at_naming(const PeerId& peer, const PeerId& server) {
    Bytes out{1, 9, 1};
    out.insert(out.end(), peer.bytes().begin(), peer.bytes().end());
    out.push_back(1);
    out.insert(out.end(), server.bytes().begin(), server.bytes().end());
    return out;
}

/// A Shared message, the first and last of all it has: `peer` registered under
/// `key`, at loopback's `port`.
Bytes shared_naming(const std::string& key, const PeerId& peer, uint16_t port) {
    Bytes out{1, 8, 3, 1, 1};
    const Rendezvous::Key hashed = Rendezvous::key_of(key);
    out.insert(out.end(), hashed.begin(), hashed.end());
    out.insert(out.end(), peer.bytes().begin(), peer.bytes().end());
    out.insert(out.end(), {1, 4, 127, 0, 0, 1, static_cast<uint8_t>(port >> 8), static_cast<uint8_t>(port)});
    return out;
}

} // namespace

// What the network is for: two that reach a server each, and not the same, meet.
TEST(RendezvousNetwork, PeersAtDifferentServersMeet) {
    Network network(2);
    ASSERT_TRUE(network.start());
    Node a(node_config()), b(node_config()), other(node_config());
    a.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(0)}, {"room"})));
    b.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(1)}, {"room"})));
    other.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(1)}, {"another room"})));
    ASSERT_TRUE(a.start() && other.start());
    ASSERT_TRUE(wait_for([&] { return network.servers[1]->shared() == 1; }));
    ASSERT_OK(b.start());
    EXPECT_TRUE(wait_for([&] { return connected(a, b) && connected(b, a); }));
    EXPECT_FALSE(connected(a, other));
    other.stop();
    b.stop();
    a.stop();
}

// A key watched at one server counts those registered at any, one at two of them
// once, and is told as they go.
TEST(RendezvousNetwork, AWatchedKeyCountsThePeersOfEveryServerOnce) {
    Network network(2);
    ASSERT_TRUE(network.start());
    Node w(node_config()), a(node_config()), b(node_config());
    Rendezvous::Config watch = client_of({network.at(0)});
    watch.watched = {"ann"};
    auto* at_w = w.add_subsystem(std::make_unique<Rendezvous>(watch));
    a.add_subsystem(std::make_unique<Rendezvous>(client_of(network.list(), {"ann"})));
    auto* at_b = b.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(1)}, {"ann"})));
    ASSERT_TRUE(w.start() && a.start());
    ASSERT_TRUE(wait_for([&] {
        return network.servers[0]->registrations() == 1 && network.servers[1]->registrations() == 1 &&
               network.servers[0]->shared() == 1 && network.servers[1]->shared() == 1;
    }));
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 1; }));
    ASSERT_OK(b.start());
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 2; }));
    at_b->set_keys({});
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 1; }));
    a.stop();
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 0; }));
    b.stop();
    w.stop();
}

// The peers of a network are counted at any of its servers: one at two of them
// once, and one under a single key apart from one under more.
TEST(RendezvousNetwork, ItsPeersAreCountedOnceWhereverTheyAre) {
    Network network(2);
    ASSERT_TRUE(network.start());
    Node both(node_config()), far(node_config()), room(node_config());
    both.add_subsystem(std::make_unique<Rendezvous>(client_of(network.list(), {"ann", "ann's"})));
    far.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(1)}, {"bob", "bob's"})));
    room.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(1)}, {"room"})));
    ASSERT_TRUE(both.start() && far.start() && room.start());
    ASSERT_TRUE(wait_for([&] {
        return network.servers[0]->registrations() == 2 && network.servers[0]->shared() == 5 &&
               network.servers[1]->registrations() == 5 && network.servers[1]->shared() == 2;
    }));
    EXPECT_EQ(network.servers[0]->registered_peers(2).here, 1u);
    EXPECT_EQ(network.servers[1]->registered_peers(2).here, 2u);
    EXPECT_EQ(network.servers[1]->registered_peers().here, 3u);
    for (const Rendezvous* server : network.servers) {
        EXPECT_EQ(server->registered_peers(2).anywhere, 2u);
        EXPECT_EQ(server->registered_peers().anywhere, 3u);
        EXPECT_EQ(server->refused().shared, 0u);
    }
    room.stop();
    far.stop();
    both.stop();
}

// A client keeps the first two to connect, closes the rest, and takes another in
// the place of one lost.
TEST(RendezvousNetwork, AClientKeepsTheNearestAndReplacesOneLost) {
    Network network(3);
    ASSERT_TRUE(network.start());
    Node a(node_config());
    auto* at_a = a.add_subsystem(std::make_unique<Rendezvous>(client_of(network.list(), {"room"})));
    ASSERT_OK(a.start());
    ASSERT_TRUE(wait_for([&] { return a.peer_count() == 2 && at_a->servers().size() == 2; }));
    std::this_thread::sleep_for(700ms);
    EXPECT_EQ(a.peer_count(), 2u) << "the third was dialed again";
    EXPECT_EQ(connected_servers(*at_a), 2u);

    size_t lost = 0;
    while (!connected(a, *network.nodes[lost])) ++lost;
    network.nodes[lost]->stop();
    EXPECT_TRUE(wait_for([&] {
        for (size_t i = 0; i < 3; ++i)
            if (i != lost && !connected(a, *network.nodes[i])) return false;
        return connected_servers(*at_a) == 2;
    }));
    a.stop();
}

// One of the network is known for a server as it connects, before its Hello.
TEST(RendezvousNetwork, AServerIsKnownAsItConnects) {
    Network network(1);
    ASSERT_TRUE(network.start());
    Node a(node_config());
    Rendezvous* at_a = nullptr;
    std::atomic<int> servers{0}, others{0};
    a.on_peer_connected([&](const Peer& peer) { ++(at_a->is_server(peer.id()) ? servers : others); });
    at_a = a.add_subsystem(std::make_unique<Rendezvous>(client_of(network.list(), {"room"})));
    ASSERT_OK(a.start());
    EXPECT_TRUE(wait_for([&] { return servers == 1; }));
    EXPECT_EQ(others, 0);
    a.stop();
}

// A peer whose link to its server is replaced by another is there all along, for
// those at the other servers too. Over TCP nothing says where it is dialed until
// it has identified itself on the new link.
TEST(RendezvousNetwork, APeerOnAnotherLinkIsStillThereForTheOtherServers) {
    Network network(2);
    ASSERT_TRUE(network.start());
    NodeConfig tcp = node_config();
    tcp.enable_udp = false;
    Node a(tcp), w(node_config()), b(node_config());
    a.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(0)}, {"ann"})));
    Rendezvous::Config watch = client_of({network.at(1)});
    watch.watched = {"ann"};
    auto* at_w = w.add_subsystem(std::make_unique<Rendezvous>(watch));
    std::atomic<int> least{1};
    at_w->on_watched([&](const std::string&, size_t n) {
        if (n == 0) least = 0;
    });
    std::atomic<int> rerouted{0};
    network.nodes[0]->on_peer_rerouted([&](const Peer& peer) { rerouted += peer.id() == a.local_id(); });
    ASSERT_TRUE(a.start() && w.start());
    ASSERT_TRUE(wait_for([&] { return at_w->registered("ann") == 1; }));

    a.connect("127.0.0.1", network.nodes[0]->listen_port());
    ASSERT_TRUE(wait_for([&] { return rerouted > 0; }));
    std::this_thread::sleep_for(500ms);
    EXPECT_EQ(at_w->registered("ann"), 1u);
    EXPECT_EQ(least, 1) << "gone for a moment";
    // And where it is dialed is known there: one that comes to the other meets it.
    b.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(1)}, {"ann"})));
    ASSERT_OK(b.start());
    EXPECT_TRUE(wait_for([&] { return connected(a, b); }));
    b.stop();
    w.stop();
    a.stop();
}

// And every address it has is told of again, not only where its packets come
// from: one on its own network, at another server, dials the others.
TEST(RendezvousNetwork, APeerOnAnotherLinkIsToldOfAtAllItsAddresses) {
    Network network(2);
    ASSERT_TRUE(network.start());
    NodeConfig any = node_config();
    any.bind_address = "0.0.0.0";
    Node a(any);
    a.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(0)}, {"room"})));
    std::atomic<int> rerouted{0};
    network.nodes[0]->on_peer_rerouted([&](const Peer& peer) { rerouted += peer.id() == a.local_id(); });
    ASSERT_OK(a.start());
    ASSERT_TRUE(wait_for([&] { return network.servers[1]->shared() == 1; }));

    // How many the other server names to one that registers there.
    const auto told = [&] {
        std::atomic<int> endpoints{-1};
        Node x(node_config());
        x.on(MessageType::Rendezvous, [&](const Peer&, ByteView message) {
            constexpr size_t kAt = 3 + PeerId::kSize;
            if (message.size() > kAt && message.data()[1] == kOpPeers) endpoints = message.data()[kAt];
        });
        if (!x.start()) return -1;
        x.connect("127.0.0.1", network.nodes[1]->listen_port());
        if (!wait_for([&] { return connected(x, *network.nodes[1]); })) return -1;
        const Bytes message = register_message("room");
        x.send(network.nodes[1]->local_id(), MessageType::Rendezvous, ByteView(message));
        wait_for([&] { return endpoints >= 0; }, 5s);
        x.stop();
        return endpoints.load();
    };
    const int before = told();
    ASSERT_GE(before, 1);
    if (before == 1) GTEST_SKIP() << "this host has no address but loopback's";
    a.connect("127.0.0.1", network.nodes[0]->listen_port());
    ASSERT_TRUE(wait_for([&] { return rerouted > 0; }));
    std::this_thread::sleep_for(500ms);
    EXPECT_EQ(told(), before);
    a.stop();
}

// A server that joins later is told all there is, more than one message holds.
TEST(RendezvousNetwork, AServerThatComesIsToldAllThereIs) {
    constexpr size_t kKeys = 250;
    Rendezvous::Config config = serving();
    config.max_keys_per_peer = kKeys;
    config.request_budget    = 2 * kKeys;
    Network network(2, config);
    ASSERT_OK(network.nodes[0]->start());
    Node a(node_config());
    std::vector<std::string> keys;
    for (size_t i = 0; i < kKeys; ++i) keys.push_back("room " + std::to_string(i));
    a.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(0)}, keys)));
    ASSERT_OK(a.start());
    ASSERT_TRUE(wait_for([&] { return network.servers[0]->registrations() == kKeys; }));

    ASSERT_OK(network.nodes[1]->start());
    for (Rendezvous* server : network.servers) server->set_network(network.list());
    EXPECT_TRUE(wait_for([&] { return network.servers[1]->shared() == kKeys; }));
    EXPECT_EQ(network.servers[0]->shared(), 0u);
    a.stop();
    EXPECT_TRUE(wait_for([&] { return network.servers[1]->shared() == 0; }));
}

// Servers connected already as each learns that they are a network: told of one
// another's peers as any others are.
TEST(RendezvousNetwork, ServersConnectedBeforeTheyWereANetworkShareAlike) {
    Network network(2);
    ASSERT_TRUE(network.nodes[0]->start() && network.nodes[1]->start());
    network.nodes[0]->connect("127.0.0.1", network.nodes[1]->listen_port());
    ASSERT_TRUE(wait_for([&] {
        return network.servers[0]->servers().size() == 1 && network.servers[1]->servers().size() == 1;
    }));
    for (Rendezvous* server : network.servers) server->set_network(network.list());
    Node a(node_config()), b(node_config());
    a.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(0)}, {"room"})));
    b.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(1)}, {"room"})));
    ASSERT_TRUE(a.start() && b.start());
    EXPECT_TRUE(wait_for([&] { return connected(a, b); }));
    EXPECT_EQ(network.servers[0]->shared(), 1u);
    EXPECT_EQ(network.servers[1]->shared(), 1u);
    b.stop();
    a.stop();
}

// The link between servers lost, what one told stands a while, and then goes.
TEST(RendezvousNetwork, WhatALostServerToldGoesAfterAWhile) {
    Rendezvous::Config config = serving();
    config.keep_shared = 600ms;
    Network network(2, config);
    ASSERT_TRUE(network.start());
    Node a(node_config()), w(node_config());
    a.add_subsystem(std::make_unique<Rendezvous>(client_of({network.at(0)}, {"ann"})));
    Rendezvous::Config watch = client_of({network.at(1)});
    watch.watched = {"ann"};
    auto* at_w = w.add_subsystem(std::make_unique<Rendezvous>(watch));
    ASSERT_TRUE(a.start() && w.start());
    ASSERT_TRUE(wait_for([&] { return at_w->registered("ann") == 1; }));

    network.nodes[0]->stop();
    ASSERT_TRUE(wait_for([&] { return network.nodes[1]->peer_count() == 1; }));
    EXPECT_EQ(network.servers[1]->shared(), 1u);
    EXPECT_TRUE(wait_for([&] { return at_w->registered("ann") == 0; }));
    EXPECT_EQ(network.servers[1]->shared(), 0u);
    w.stop();
    a.stop();
}

// Only a server of the network is heard: anyone else's word on who is where is
// dropped, and one taken out of it is let go of with all it told.
TEST(RendezvousNetwork, OnlyAServerOfTheNetworkIsHeard) {
    Network network(2);
    ASSERT_TRUE(network.start());
    Node stranger(node_config());
    ASSERT_OK(stranger.start());
    stranger.connect("127.0.0.1", network.nodes[0]->listen_port());
    ASSERT_TRUE(wait_for([&] { return connected(stranger, *network.nodes[0]); }));
    const Bytes told = shared_naming("room", some_id(9), 9);
    stranger.send(network.nodes[0]->local_id(), MessageType::Rendezvous, ByteView(told));
    // The same from one of them is kept: what the stranger said was dropped for who it is.
    network.nodes[1]->send(network.nodes[0]->local_id(), MessageType::Rendezvous, ByteView(told));
    ASSERT_TRUE(wait_for([&] { return network.servers[0]->shared() == 1; }));
    std::this_thread::sleep_for(100ms);
    EXPECT_EQ(network.servers[0]->shared(), 1u);

    network.servers[0]->set_network({network.at(0)});
    EXPECT_TRUE(wait_for([&] {
        return network.servers[0]->shared() == 0 && !connected(*network.nodes[0], *network.nodes[1]);
    }));
    stranger.stop();
}

// Told of one no dial reaches, at a server this node is not at: it goes there,
// and asks for a relay once it has.
TEST(RendezvousNetwork, TheServerOfAPeerNotReachedIsJoined) {
    Network network(1);  // the server the peer is at
    ASSERT_TRUE(network.start());
    RelayRecorder* relay = nullptr;
    Unreached one([&](Node& node) { relay = node.add_subsystem(std::make_unique<RelayRecorder>()); });
    ASSERT_TRUE(one.start());
    one.hello();
    // Known, but as good as far away: the one connected already is enough.
    Rendezvous::Server here{one.server.local_id(), {HostAddress{"127.0.0.1", one.server.listen_port()}}};
    one.rendezvous->set_network({here});
    ASSERT_TRUE(wait_for([&] { return connected_servers(*one.rendezvous) == 1; }));

    one.rendezvous->set_network({here, network.at(0)});
    const Bytes at = at_naming(one.nowhere, network.nodes[0]->local_id());
    one.tell();
    one.server.send(one.a.local_id(), MessageType::Rendezvous, ByteView(at));
    EXPECT_TRUE(wait_for([&] { return !relay->asked().empty(); }));
    EXPECT_EQ(relay->asked().front(), one.nowhere);
    EXPECT_TRUE(connected(one.a, *network.nodes[0])) << "asked for a relay before it was there";
}

// The settings' server changed as a node runs: the one left out is let go of.
TEST(Rendezvous, ServersGivenAsANodeRunsTakeThePlaceOfThoseBefore) {
    Node one(node_config()), two(node_config());
    auto* at_one = one.add_subsystem(std::make_unique<Rendezvous>(serving()));
    auto* at_two = two.add_subsystem(std::make_unique<Rendezvous>(serving()));
    ASSERT_TRUE(one.start() && two.start());
    Node a(node_config());
    auto* at_a = a.add_subsystem(std::make_unique<Rendezvous>(meeting("room", one.listen_port())));
    ASSERT_OK(a.start());
    ASSERT_TRUE(wait_for([&] { return at_one->registrations() == 1; }));
    ASSERT_EQ(at_a->given().size(), 1u);
    EXPECT_TRUE(at_a->given()[0].connected);

    at_a->set_servers({HostAddress{"127.0.0.1", two.listen_port()}});
    EXPECT_TRUE(wait_for([&] { return at_two->registrations() == 1 && at_one->registrations() == 0; }));
    EXPECT_FALSE(connected(a, one));
    a.stop();
    two.stop();
    one.stop();
}

// A server let go of hears nothing more, though its Hello comes before the link
// is closed: here nothing closes it (MeddledNetwork has no disconnect()).
TEST(Rendezvous, AServerLetGoOfIsNotRegisteredWithOnItsWayOut) {
    for (const bool of_network : {false, true}) {
        SCOPED_TRACE(of_network ? "of the network" : "given");
        Node server(node_config());  // speaks the wire by hand
        Heard heard(server);
        ASSERT_OK(server.start());
        const HostAddress at{"127.0.0.1", server.listen_port()};

        Rendezvous::Config config = meeting("room", 0);
        if (of_network) {
            config.network = {{.id = server.local_id(), .at = {at}}};
        } else {
            config.servers = {at};
        }
        test::MeddledNetwork network;
        Node a(node_config());
        auto& rendezvous =
            a.add_subsystem(std::make_unique<test::Meddled<Rendezvous>>(network, config))->subsystem;
        ASSERT_OK(a.start());
        ASSERT_TRUE(wait_for([&] {
            return of_network ? rendezvous.network()[0].connected : rendezvous.given()[0].connected;
        }));

        if (of_network) {
            rendezvous.set_network({});
        } else {
            rendezvous.set_servers({});
        }
        EXPECT_FALSE(rendezvous.is_server(server.local_id()));
        const Bytes hi = hello();
        server.send(a.local_id(), MessageType::Rendezvous, ByteView(hi));
        std::this_thread::sleep_for(300ms);
        rendezvous.set_keys({"room", "another"});
        std::this_thread::sleep_for(200ms);
        EXPECT_EQ(heard.count(kOpRegister), 0u) << "keys told to a server let go of";
        EXPECT_FALSE(rendezvous.is_server(server.local_id()));

        a.stop();
        server.stop();
    }
}
