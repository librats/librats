// The DHT over real UDP sockets on the loopback interface: its transport alone, a node on it, and
// what DhtClient makes of them.

#include "librats/dht/dht.h"
#include "librats/dht/node.h"
#include "librats/dht/udp_transport.h"

#include <degitx/async/loop_thread.hpp>
#include <degitx/net/udp.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "test_address.h"
#include "test_bytes.h"
#include "test_loopback.h"
#include "test_status.h"

using namespace librats;
using namespace std::chrono_literals;

namespace {

dht::NodeId nid(uint8_t v) {
    dht::NodeId id;
    id.fill(v);
    return id;
}

dht::TimePoint now() { return std::chrono::steady_clock::now(); }

template <class Pred>
bool wait_until(Pred pred, std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(5ms);
    }
    return pred();
}

// Turns `loop` until `done`, for five seconds at most.
template <class Pred>
bool run_until(degitx::async::EventLoop& loop, Pred done) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!done() && std::chrono::steady_clock::now() < deadline) EXPECT_OK(loop.run_once(10ms));
    return done();
}

std::unique_ptr<dht::UdpTransport> open_loopback(degitx::async::EventLoop& loop, int port = 0) {
    auto opened = dht::UdpTransport::open(loop, port, "127.0.0.1", AddressFamily::IPv4);
    EXPECT_OK(opened);
    return opened ? std::move(*opened) : nullptr;
}

// A DhtClient on the loopback interface that knows nobody.
std::unique_ptr<DhtClient> loopback_client() {
    auto client = std::make_unique<DhtClient>(0, "127.0.0.1", "", AddressFamily::IPv4);
    EXPECT_OK(client->start());
    return client;
}

} // namespace

// ---- UdpTransport ----

TEST(DhtUdpTransport, CarriesDatagramsBothWays) {
    const auto loop = librats_test::make_loop();
    const auto a = open_loopback(*loop);
    const auto b = open_loopback(*loop);

    Bytes at_a, at_b;
    ASSERT_OK(a->receive([&](ByteView datagram, const Address& from) {
        EXPECT_EQ(from, make_address("127.0.0.1", b->port()));
        at_a = datagram.to_bytes();
    }));
    ASSERT_OK(b->receive([&](ByteView datagram, const Address& from) {
        at_b = datagram.to_bytes();
        b->send(from, {'p', 'o', 'n', 'g'});
    }));
    a->send(make_address("127.0.0.1", b->port()), {'p', 'i', 'n', 'g'});

    ASSERT_TRUE(run_until(*loop, [&] { return !at_a.empty(); }));
    EXPECT_EQ(at_b, Bytes({'p', 'i', 'n', 'g'}));
    EXPECT_EQ(at_a, Bytes({'p', 'o', 'n', 'g'}));
}

// A peer that sends to a port nobody has any more gets an ICMP report on some systems: the socket
// goes on receiving all the same.
TEST(DhtUdpTransport, OutlivesADestinationThatIsGone) {
    const auto loop = librats_test::make_loop();
    const auto a = open_loopback(*loop);
    uint16_t gone = 0;
    { gone = open_loopback(*loop)->port(); }

    int received = 0;
    ASSERT_OK(a->receive([&](ByteView, const Address&) { ++received; }));
    for (int i = 0; i < 3; ++i) a->send(make_address("127.0.0.1", gone), {1});
    for (int i = 0; i < 5; ++i) ASSERT_OK(loop->run_once(10ms));
    open_loopback(*loop)->send(make_address("127.0.0.1", a->port()), {2});
    EXPECT_TRUE(run_until(*loop, [&] { return received == 1; }));
}

// No KRPC message is this large; half of one would be read as a broken one.
TEST(DhtUdpTransport, DropsWhatDoesNotFit) {
    const auto loop = librats_test::make_loop();
    const auto a = open_loopback(*loop);
    const auto b = open_loopback(*loop);
    std::vector<size_t> sizes;
    ASSERT_OK(a->receive([&](ByteView d, const Address&) { sizes.push_back(d.size()); }));
    for (const size_t size : {size_t{5000}, size_t{4096}, size_t{100}})
        b->send(make_address("127.0.0.1", a->port()), Bytes(size, 7));
    ASSERT_TRUE(run_until(*loop, [&] { return sizes.size() >= 2; }));
    EXPECT_EQ(sizes, (std::vector<size_t>{4096, 100}));
}

// The port of another program is not shared with it: each would hear a part of what is sent there.
TEST(DhtUdpTransport, TakesAnotherPortWhenItsOwnIsTaken) {
    const auto loop = librats_test::make_loop();
    const auto holder = librats_test::loopback_udp(*loop);
    const uint16_t taken = librats_test::port_of(holder);
    const auto transport = open_loopback(*loop, taken);
    ASSERT_TRUE(transport);
    EXPECT_NE(transport->port(), taken);
    EXPECT_NE(transport->port(), 0);
}

TEST(DhtUdpTransport, RefusesWhatIsNoPortOrAddress) {
    const auto loop = librats_test::make_loop();
    const auto open = [&](int port, const std::string& ip, AddressFamily family) {
        return dht::UdpTransport::open(*loop, port, ip, family);
    };
    EXPECT_EQ(open(-1, "", AddressFamily::IPv4), Errc::invalid_argument);
    EXPECT_EQ(open(65536, "", AddressFamily::IPv4), Errc::invalid_argument);
    EXPECT_EQ(open(0, "here", AddressFamily::IPv4), Errc::invalid_argument);
    EXPECT_EQ(open(0, "::1", AddressFamily::IPv4), Errc::invalid_argument);
    EXPECT_EQ(open(0, "127.0.0.1", AddressFamily::IPv6), Errc::invalid_argument);
}

// ---- Nodes on it ----

// Two real nodes: b bootstraps off a, a announces under an info-hash, and a later lookup finds the
// peer announced: socket, loop, server handlers, tokens and traversal from end to end.
TEST(DhtUdp, TwoNodesAnnounceAndFind) {
    const auto loop = librats_test::make_loop();
    const auto ta = open_loopback(*loop);
    const auto tb = open_loopback(*loop);
    dht::Node a(*ta, nid(0x11), /*ipv6=*/false);
    dht::Node b(*tb, nid(0x22), /*ipv6=*/false);
    ASSERT_OK(ta->receive([&](ByteView d, const Address& from) { a.on_datagram(d, from, now()); }));
    ASSERT_OK(tb->receive([&](ByteView d, const Address& from) { b.on_datagram(d, from, now()); }));

    b.bootstrap({make_address("127.0.0.1", ta->port())}, now());
    ASSERT_TRUE(run_until(*loop, [&] {
        return a.routing_table().size() >= 1 && b.routing_table().size() >= 1;
    })) << "nodes did not discover each other";

    const dht::InfoHash info_hash = nid(0x55);
    bool announced = false;
    a.announce_peer(info_hash, ta->port(), /*implied_port=*/false, {},
                    [&](const std::vector<Address>&) { announced = true; }, now());
    ASSERT_TRUE(run_until(*loop, [&] { return announced; }));

    // The announce itself may still be on its way to b as the lookup before it ends.
    std::vector<Address> found;
    const Address expected = make_address("127.0.0.1", ta->port());
    EXPECT_TRUE(run_until(*loop, [&] {
        if (!a.lookup_active(info_hash, /*announce=*/false))
            a.find_peers(info_hash, {}, [&](const std::vector<Address>& p) { found = p; }, now());
        return std::find(found.begin(), found.end(), expected) != found.end();
    })) << "the lookup did not return the announced peer";
}

// ---- DhtClient ----

TEST(DhtUdp, ClientsFindWhatAnotherAnnounced) {
    const auto hub = loopback_client();
    const auto a = loopback_client();
    const auto b = loopback_client();
    const std::vector<Address> seed{make_address("127.0.0.1", hub->get_port())};
    EXPECT_TRUE(a->bootstrap(seed));
    EXPECT_TRUE(b->bootstrap(seed));
    ASSERT_TRUE(wait_until([&] {
        return a->get_routing_table_size() > 0 && b->get_routing_table_size() > 0;
    }, 5s));

    const InfoHash hash = nid(0x77);
    ASSERT_TRUE(a->announce_peer(hash, 7777));
    std::atomic<bool> found{false};
    EXPECT_TRUE(wait_until([&] {
        b->find_peers(hash, [&](const std::vector<Address>& peers, const InfoHash&) {
            for (const Address& peer : peers)
                if (peer == make_address("127.0.0.1", 7777)) found = true;
        });
        std::this_thread::sleep_for(20ms);
        return found.load();
    }, 10s));
}

// Nothing but the clock ends a lookup whose only contact never answers.
TEST(DhtUdp, ALookupOfASilentContactEnds) {
    const auto loop = librats_test::make_loop();
    const auto silent = librats_test::loopback_udp(*loop);
    const auto client = loopback_client();
    EXPECT_TRUE(client->bootstrap({make_address("127.0.0.1", librats_test::port_of(silent))}));
    const auto hub = loopback_client();
    // Known through the hub's table as well as asked: the lookup has somebody to wait for.
    EXPECT_TRUE(client->bootstrap({make_address("127.0.0.1", hub->get_port())}));
    ASSERT_TRUE(wait_until([&] { return client->get_routing_table_size() > 0; }, 5s));
    hub->stop(); // silent from now on

    std::atomic<bool> done{false};
    ASSERT_TRUE(client->find_peers(nid(0x66), [&](const std::vector<Address>&, const InfoHash&) {
        done = true;
    }));
    EXPECT_TRUE(wait_until([&] { return client->is_search_active(nid(0x66)) || done; }, 1s));
    EXPECT_TRUE(wait_until([&] { return done.load(); }, 20s));
    EXPECT_FALSE(client->is_search_active(nid(0x66)));
}

// The node id that an external address gave it (BEP 42) is kept by a client started again.
TEST(DhtUdp, KeepsItsIdWhenStartedAgain) {
    const auto client = loopback_client();
    const NodeId before = client->get_node_id();
    client->set_external_ip("8.8.4.4");
    ASSERT_TRUE(wait_until([&] { return client->get_node_id() != before; }, 5s));
    const NodeId derived = client->get_node_id();
    client->stop();
    EXPECT_EQ(client->get_node_id(), derived);
    ASSERT_OK(client->start());
    EXPECT_EQ(client->get_node_id(), derived);
}
