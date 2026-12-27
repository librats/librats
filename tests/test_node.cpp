#include <gtest/gtest.h>
#include "test_status.h"
#include "test_paths.h"
#include "test_sockets.h"

#include "librats/node/node.h"
#include "librats/core/address.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace librats;
using namespace std::chrono_literals;

namespace {

template <typename Pred>
bool wait_for(Pred pred, std::chrono::milliseconds timeout = 10s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(1ms);
    }
    return pred();
}

std::string str(ByteView v) {
    return std::string(reinterpret_cast<const char*>(v.data()), v.size());
}

NodeConfig server_config() {
    NodeConfig c;
    c.listen_port = 0;          // ephemeral
    c.bind_address = "127.0.0.1";
    c.security = NodeConfig::Security::Noise;
    c.protocol = librats_test::test_protocol();
    return c;
}

NodeConfig client_config() {
    NodeConfig c = server_config();
    c.enable_listen = false;    // dial-only
    return c;
}

// A repeating byte pattern, large enough to span many frames / recv boundaries.
std::string big_payload(size_t n) {
    std::string s(n, '\0');
    for (size_t i = 0; i < n; ++i) s[i] = static_cast<char>((i * 131 + 7) & 0xFF);
    return s;
}

} // namespace

// Connect, send on a named channel, get a reply — all encrypted end to end.
TEST(NodeTest, ConnectAndEchoMessage) {
    Node server(server_config());
    Node client(client_config());

    std::atomic<int> server_peers{0}, client_peers{0};
    server.on_peer_connected([&](const Peer&) { server_peers++; });
    client.on_peer_connected([&](const Peer&) { client_peers++; });

    // Server echoes whatever arrives on "chat" back to the sender.
    server.on("chat", [](const Peer& from, ByteView msg) { from.send("chat", msg); });

    std::mutex mu;
    std::string got;
    client.on("chat", [&](const Peer&, ByteView msg) {
        std::lock_guard<std::mutex> lock(mu);
        got = str(msg);
    });

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    client.connect("127.0.0.1", server.listen_port());
    // The peer table is populated just before on_peer_connected fires, so waiting
    // on peer_count() alone can observe the table while the callback is pending.
    ASSERT_TRUE(wait_for([&] {
        return client.peer_count() == 1 && server.peer_count() == 1 &&
               server_peers.load() == 1 && client_peers.load() == 1;
    })) << "peers: client=" << client.peer_count() << " server=" << server.peer_count()
        << " callbacks: client=" << client_peers.load() << " server=" << server_peers.load();

    EXPECT_EQ(client.peer_count(), 1u);
    EXPECT_EQ(server.peer_count(), 1u);

    // Both directories learned the other's self-certifying id.
    EXPECT_TRUE(client.peer(server.local_id()).has_value());
    EXPECT_TRUE(server.peer(client.local_id()).has_value());

    client.send(server.local_id(), "chat", ByteView(std::string("hello node")));
    ASSERT_TRUE(wait_for([&] { std::lock_guard<std::mutex> l(mu); return got == "hello node"; }))
        << "no echo received";

    client.stop();
    server.stop();
}

// Replying through the Peer handle passed to the message callback.
TEST(NodeTest, ReplyViaPeerHandle) {
    Node server(server_config());
    Node client(client_config());

    server.on("ping", [](const Peer& from, ByteView) { from.send("pong", ByteView(std::string("ok"))); });

    std::atomic<bool> ponged{false};
    client.on("pong", [&](const Peer&, ByteView msg) { if (str(msg) == "ok") ponged = true; });

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; }));

    client.send(server.local_id(), "ping", ByteView());
    ASSERT_TRUE(wait_for([&] { return ponged.load(); }));

    client.stop();
    server.stop();
}

// Hub broadcasts to all connected spokes.
TEST(NodeTest, BroadcastToAllPeers) {
    Node hub(server_config());
    Node a(client_config());
    Node b(client_config());

    std::atomic<int> got_a{0}, got_b{0};
    a.on("news", [&](const Peer&, ByteView m) { if (str(m) == "extra") got_a++; });
    b.on("news", [&](const Peer&, ByteView m) { if (str(m) == "extra") got_b++; });

    ASSERT_OK(hub.start());
    ASSERT_OK(a.start());
    ASSERT_OK(b.start());

    a.connect("127.0.0.1", hub.listen_port());
    b.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 2; }))
        << "hub peers: " << hub.peer_count();

    hub.broadcast("news", ByteView(std::string("extra")));
    ASSERT_TRUE(wait_for([&] { return got_a.load() == 1 && got_b.load() == 1; }))
        << "a=" << got_a.load() << " b=" << got_b.load();

    a.stop();
    b.stop();
    hub.stop();
}

// A server with max_peers=1 admits one inbound peer and rejects the next.
TEST(NodeTest, MaxPeersRejectsInbound) {
    NodeConfig sc = server_config();
    sc.max_peers = 1;
    Node server(sc);
    Node a(client_config());
    Node b(client_config());

    ASSERT_OK(server.start());
    ASSERT_OK(a.start());
    ASSERT_OK(b.start());

    a.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.peer_count() == 1; }));
    EXPECT_TRUE(server.peer_limit_reached());

    // b's inbound is refused (at accept or by the on_established backstop); the
    // server never exceeds its cap and b never establishes a peer to it.
    b.connect("127.0.0.1", server.listen_port());
    std::this_thread::sleep_for(700ms);
    EXPECT_EQ(server.peer_count(), 1u);
    EXPECT_EQ(b.peer_count(), 0u);
    EXPECT_GE(server.refused_peers(), 1u);
    EXPECT_EQ(a.refused_peers(), 0u);

    a.stop();
    b.stop();
    server.stop();
}

// One peer's info is what the snapshot of all says of it; nothing for another.
TEST(NodeTest, OnePeersInfoIsThatOfTheSnapshot) {
    Node server(server_config());
    Node a(client_config());
    Node b(client_config());
    ASSERT_OK(server.start());
    ASSERT_OK(a.start());
    ASSERT_OK(b.start());
    a.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.peer_count() == 1 && a.peer_count() == 1; }));

    const auto info = a.peer_info(server.local_id());
    ASSERT_TRUE(info.has_value());
    const std::vector<PeerInfo> all = a.peers();
    ASSERT_EQ(all.size(), 1u);
    EXPECT_EQ(info->id, all.front().id);
    EXPECT_EQ(info->transport, all.front().transport);
    EXPECT_EQ(info->endpoint, all.front().endpoint);
    EXPECT_FALSE(a.peer_info(b.local_id()).has_value());

    a.stop();
    b.stop();
    server.stop();
}

// Raising the limit at runtime lets a previously-refused peer in.
TEST(NodeTest, MaxPeersRuntimeRaise) {
    NodeConfig sc = server_config();
    sc.max_peers = 1;
    Node server(sc);
    Node a(client_config());
    Node b(client_config());

    ASSERT_OK(server.start());
    ASSERT_OK(a.start());
    ASSERT_OK(b.start());

    a.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.peer_count() == 1; }));

    server.set_max_peers(2);
    EXPECT_EQ(server.max_peers(), 2u);

    b.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.peer_count() == 2; }))
        << "b not admitted after raising the limit; server peers=" << server.peer_count();
    EXPECT_TRUE(server.peer_limit_reached());  // now full again at 2/2

    a.stop();
    b.stop();
    server.stop();
}

// Nodes with a different protocol id cannot connect (the handshake prologue
// diverges, failing the Noise handshake). Cross-application isolation.
TEST(NodeTest, ProtocolMismatchPreventsConnection) {
    NodeConfig sc = server_config(); sc.protocol = "app-a";
    NodeConfig cc = client_config(); cc.protocol = "app-b";
    Node server(sc);
    Node client(cc);

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());

    std::this_thread::sleep_for(700ms);  // ample time for a handshake to fail
    EXPECT_EQ(server.peer_count(), 0u);
    EXPECT_EQ(client.peer_count(), 0u);

    client.stop();
    server.stop();
}

// A matching custom protocol connects normally.
TEST(NodeTest, MatchingCustomProtocolConnects) {
    NodeConfig sc = server_config(); sc.protocol = "myapp/3.1";
    NodeConfig cc = client_config(); cc.protocol = "myapp/3.1";
    Node server(sc);
    Node client(cc);

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.peer_count() == 1 && client.peer_count() == 1; }));

    client.stop();
    server.stop();
}

// Disconnecting one side fires the peer-disconnected event on the other.
TEST(NodeTest, DisconnectNotifiesPeer) {
    Node server(server_config());
    Node client(client_config());

    std::atomic<int> server_disconnects{0};
    server.on_peer_disconnected([&](PeerId, CloseReason) { server_disconnects++; });

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.peer_count() == 1; }));

    client.stop();  // drops the connection
    ASSERT_TRUE(wait_for([&] { return server_disconnects.load() == 1; }));
    EXPECT_EQ(server.peer_count(), 0u);

    server.stop();
}

// stop() must release the bound listen port immediately, not leak it until the
// Node is destroyed. Regression: a stopped node kept the port bound, so a fresh
// node on the same fixed port failed to bind (as seen in the Node.js test suite,
// which reuses fixed ports across sequential cases). We learn a real free port
// from an ephemeral bind, stop, then re-bind that exact port; a listener still
// bound there would refuse the second bind.
TEST(NodeTest, StopReleasesListenPort) {
    uint16_t port = 0;
    {
        NodeConfig c = server_config();       // ephemeral
        Node first(c);
        ASSERT_OK(first.start());
        port = first.listen_port();
        ASSERT_GT(port, 0);
        first.stop();                         // must free the port here
    }

    NodeConfig c = server_config();
    c.listen_port = port;                     // reuse the exact port
    Node second(c);
    EXPECT_OK(second.start());              // fails if stop() leaked the port
    EXPECT_EQ(second.listen_port(), port);
    second.stop();
}

// A configured port somebody else already holds is walked past, not fatal: the
// node starts on one of the next few ports instead of leaving the host without
// a node. Only a clash gets this treatment — see RobustAgainstBadInputs, where
// an un-bindable address still fails start().
TEST(NodeTest, TakenPortWalksToNextFreePort) {
    Node squatter(server_config());           // ephemeral
    ASSERT_OK(squatter.start());
    const uint16_t taken = squatter.listen_port();
    ASSERT_GT(taken, 0);

    NodeConfig c = server_config();
    c.listen_port = taken;                    // occupied by the node above
    Node node(c);
    ASSERT_OK(node.start()) << "a taken port should not fail start()";
    EXPECT_NE(node.listen_port(), taken);
    EXPECT_GT(node.listen_port(), taken);
    EXPECT_LE(node.listen_port(), taken + 4); // kBindAttempts - 1 steps up

    node.stop();
    squatter.stop();
}

// A multi-megabyte payload round-trips byte-exact, under both security modes.
// Exercises frame chunking + reassembly across recv boundaries (and per-frame
// AEAD when encrypted). Parameterized over Noise / Plaintext.
class NodeLargePayloadTest : public ::testing::TestWithParam<NodeConfig::Security> {};

TEST_P(NodeLargePayloadTest, RoundTripsIntact) {
    NodeConfig sc = server_config(); sc.security = GetParam();
    NodeConfig cc = client_config(); cc.security = GetParam();
    Node server(sc);
    Node client(cc);

    server.on("blob", [](const Peer& from, ByteView msg) { from.send("blob", msg); });

    std::mutex mu;
    std::string got;
    client.on("blob", [&](const Peer&, ByteView msg) {
        std::lock_guard<std::mutex> l(mu); got = str(msg);
    });

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));

    const std::string payload = big_payload(2 * 1024 * 1024 + 333);  // ~2MB, not frame-aligned
    client.send(server.local_id(), "blob", ByteView(payload));
    ASSERT_TRUE(wait_for([&] { std::lock_guard<std::mutex> l(mu); return got.size() == payload.size(); }))
        << "large payload not fully received";
    {
        std::lock_guard<std::mutex> l(mu);
        EXPECT_EQ(got, payload);  // byte-exact, not just same length
    }

    client.stop();
    server.stop();
}

INSTANTIATE_TEST_SUITE_P(Security, NodeLargePayloadTest,
                         ::testing::Values(NodeConfig::Security::Noise, NodeConfig::Security::Plaintext));

// Empty and single-byte payloads survive framing end to end (classic off-by-one
// territory for length-prefixed frames).
TEST(NodeTest, TinyPayloadsRoundTrip) {
    Node server(server_config());
    Node client(client_config());

    server.on("echo", [](const Peer& from, ByteView msg) { from.send("echo", msg); });

    std::mutex mu;
    std::vector<size_t> sizes;
    client.on("echo", [&](const Peer&, ByteView msg) {
        std::lock_guard<std::mutex> l(mu); sizes.push_back(msg.size());
    });

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));

    client.send(server.local_id(), "echo", ByteView());                       // empty
    client.send(server.local_id(), "echo", ByteView(std::string("x")));       // one byte
    ASSERT_TRUE(wait_for([&] { std::lock_guard<std::mutex> l(mu); return sizes.size() == 2; }));
    {
        std::lock_guard<std::mutex> l(mu);
        std::sort(sizes.begin(), sizes.end());
        EXPECT_EQ(sizes[0], 0u);
        EXPECT_EQ(sizes[1], 1u);
    }

    client.stop();
    server.stop();
}

// N near-simultaneous dials to the same peer collapse to a single connection
// (duplicate-connection dedup), not N peers on either side.
TEST(NodeTest, DuplicateDialsDedupToOnePeer) {
    Node server(server_config());
    Node client(client_config());

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    const uint16_t port = server.listen_port();
    for (int i = 0; i < 6; ++i) client.connect("127.0.0.1", port);  // fire before any handshake settles

    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }))
        << "client=" << client.peer_count() << " server=" << server.peer_count();
    std::this_thread::sleep_for(500ms);  // let any duplicates that were in flight surface
    EXPECT_EQ(client.peer_count(), 1u);
    EXPECT_EQ(server.peer_count(), 1u);

    client.stop();
    server.stop();
}

// Two nodes dialing each other at the same instant, each racing both transports,
// leave several live links between the same pair. Each end then resolves that on
// its own, from what it alone can see — and the whole design rests on them landing
// on the SAME link. If they did not, each would tear down the link the other kept
// and the peer would be lost entirely, which is the failure this checks for.
//
// The check is exact rather than approximate: between two nodes a link is named by
// who dialed it and over which wire, so two ends have kept one link if and only if
// they disagree about its direction and agree about its transport.
TEST(NodeTest, SimultaneousCrossConnectConvergesOnOneLinkAtBothEnds) {
    NodeConfig cfg = server_config();
    // Both dials race their fallback transport in immediately, so the rounds cover
    // links that differ by wire as well as by who dialed them.
    cfg.transport_fallback_ms = 1;

    for (int round = 0; round < 5; ++round) {
        Node a(cfg), b(cfg);
        ASSERT_OK(a.start()) << "round " << round;
        ASSERT_OK(b.start()) << "round " << round;

        const uint16_t port_a = a.listen_port(), port_b = b.listen_port();
        a.connect("127.0.0.1", port_b);
        b.connect("127.0.0.1", port_a);

        ASSERT_TRUE(wait_for([&] { return a.peer_count() == 1 && b.peer_count() == 1; }))
            << "round " << round << ": a=" << a.peer_count() << " b=" << b.peer_count();
        // Losers are torn down after the survivor is registered, so a settled state
        // is only meaningful once whatever was in flight has surfaced. Watching for
        // the count to leave 1 costs the same as sleeping through the window when
        // nothing happens, and catches the collapse the moment it does — which is
        // also what keeps five rounds of it affordable.
        ASSERT_FALSE(wait_for([&] { return a.peer_count() != 1 || b.peer_count() != 1; }, 250ms))
            << "round " << round << ": the ends tore each other's link down (a="
            << a.peer_count() << " b=" << b.peer_count() << ")";

        const PeerInfo link_a = a.peers().front(), link_b = b.peers().front();
        EXPECT_EQ(link_a.transport, link_b.transport)
            << "round " << round << ": the two ends kept links on different wires";
        EXPECT_NE(link_a.direction, link_b.direction)
            << "round " << round << ": the two ends each kept the link they dialed";

        a.stop();
        b.stop();
    }
}

// What one end says on "connected" may go on the link that loses the race and be
// lost with it; on_peer_rerouted is the word to say it again. Here each end greets
// the other on connect and again when rerouted, and every round each is greeted —
// whichever link survives, however many of the rounds took the other first.
TEST(NodeTest, WhatWasSaidOnALinkThatLostTheRaceIsSaidAgain) {
    NodeConfig cfg = server_config();
    cfg.transport_fallback_ms = 1;

    for (int round = 0; round < 5; ++round) {
        Node a(cfg), b(cfg);
        std::atomic<int> greeted_a{0}, greeted_b{0};
        for (auto [node, greeted] : {std::pair{&a, &greeted_a}, std::pair{&b, &greeted_b}}) {
            node->on("hello", [greeted](const Peer&, ByteView) { ++*greeted; });
            const auto greet = [](const Peer& peer) {
                peer.send("hello", ByteView(std::string("hi")));
            };
            node->on_peer_connected(greet);
            node->on_peer_rerouted(greet);
        }
        ASSERT_OK(a.start()) << "round " << round;
        ASSERT_OK(b.start()) << "round " << round;
        a.connect("127.0.0.1", b.listen_port());
        b.connect("127.0.0.1", a.listen_port());

        EXPECT_TRUE(wait_for([&] { return greeted_a > 0 && greeted_b > 0; }))
            << "round " << round << ": a greeted " << greeted_a << ", b " << greeted_b;
        a.stop();
        b.stop();
    }
}

// A second link to a peer that loses to the one it already has is held open as a
// standby for a few seconds (Node::Impl::hold_standby), with nothing sent on it. A
// broadcast must respect that: it reaches the peer once, over its live link —
// not once per open connection, which delivered every broadcast twice while a
// standby was held (seen when mDNS and a manual connect() met the same peer).
TEST(NodeTest, BroadcastSkipsALinkHeldAsStandby) {
    Node a(server_config()), b(server_config());
    std::atomic<int> got_a{0}, got_b{0};
    a.on("all", [&](const Peer&, ByteView) { ++got_a; });
    b.on("all", [&](const Peer&, ByteView) { ++got_b; });
    ASSERT_OK(a.start());
    ASSERT_OK(b.start());

    // Both ends keep the link the smaller id dialed, so the second link — dialed
    // the other way — is the one turned down and held at both ends.
    Node& smaller = a.local_id() < b.local_id() ? a : b;
    Node& larger  = &smaller == &a ? b : a;
    smaller.connect("127.0.0.1", larger.listen_port());
    ASSERT_TRUE(wait_for([&] { return a.peer_count() == 1 && b.peer_count() == 1; }));
    larger.connect("127.0.0.1", smaller.listen_port());
    ASSERT_TRUE(wait_for([&] { return a.standbys() == 1 && b.standbys() == 1; }))
        << "a holds " << a.standbys() << ", b " << b.standbys();

    a.broadcast("all", ByteView(std::string("from a")));
    b.broadcast("all", ByteView(std::string("from b")));
    ASSERT_TRUE(wait_for([&] { return got_a > 0 && got_b > 0; }));
    std::this_thread::sleep_for(300ms);  // a second copy, if any, lands well within this
    EXPECT_EQ(got_a.load(), 1);
    EXPECT_EQ(got_b.load(), 1);
    EXPECT_EQ(a.standbys(), 1u) << "the standby closed before the broadcasts were checked";

    a.stop();
    b.stop();
}

// One Node instance can be started, stopped, and started again — sockets rebind
// and threads relaunch cleanly across cycles.
TEST(NodeTest, RestartCycles) {
    Node server(server_config());
    Node client(client_config());

    for (int cycle = 0; cycle < 3; ++cycle) {
        ASSERT_OK(server.start()) << "server start failed on cycle " << cycle;
        ASSERT_OK(client.start()) << "client start failed on cycle " << cycle;

        client.connect("127.0.0.1", server.listen_port());
        ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }))
            << "no connection on cycle " << cycle;

        client.stop();
        server.stop();
    }
}

// A subsystem is attached once for the node's life, however often the node is
// restarted: what attach() registers is never cleared, so attaching again would
// deliver every peer event to it once more per restart. One added between runs is
// attached at the next start.
TEST(NodeTest, RestartAttachesEachSubsystemOnce) {
    struct Counting final : Subsystem {
        std::atomic<int> attaches{0}, starts{0}, stops{0}, connected{0};
        void attach(NodeContext& ctx) override {
            ++attaches;
            ctx.network.on_peer_connected([this](const Peer&) { ++connected; });
        }
        Status start() override {
            ++starts;
            return {};
        }
        void stop() override { ++stops; }
    };

    Node server(server_config());
    Node client(client_config());
    auto* first = client.add_subsystem(std::make_unique<Counting>());
    Counting* late = nullptr;

    for (int cycle = 0; cycle < 3; ++cycle) {
        if (cycle == 1) late = client.add_subsystem(std::make_unique<Counting>());
        ASSERT_OK(server.start()) << "cycle " << cycle;
        ASSERT_OK(client.start()) << "cycle " << cycle;

        client.connect("127.0.0.1", server.listen_port());
        ASSERT_TRUE(wait_for([&] { return first->connected.load() == cycle + 1; }))
            << "cycle " << cycle << ": connected " << first->connected.load();
        if (late) {
            EXPECT_TRUE(wait_for([&] { return late->connected.load() == cycle; }));
        }

        client.stop();
        server.stop();
    }

    // Settle: a second delivery of the last event would land by now.
    std::this_thread::sleep_for(100ms);
    EXPECT_EQ(first->attaches.load(), 1);
    EXPECT_EQ(first->connected.load(), 3);
    EXPECT_EQ(first->starts.load(), 3);
    EXPECT_EQ(first->stops.load(), 3);
    ASSERT_NE(late, nullptr);
    EXPECT_EQ(late->attaches.load(), 1);
    EXPECT_EQ(late->connected.load(), 2);
}

// stop() has the subsystem to itself: its handlers have ended by then, one that was
// in the middle of something included, and none runs afterwards — not even for the
// peers the node disconnects on its way down. The next run hears everything again.
TEST(NodeTest, NoHandlerRunsOnceASubsystemIsStopped) {
    struct Listening final : Subsystem {
        std::atomic<bool> entered{false}, inside{false}, stopped{false};
        std::atomic<int>  during_stop{0}, after_stop{0}, messages{0}, disconnects{0};
        void attach(NodeContext& ctx) override {
            ctx.network.on(MessageType::Typed, [this](const Peer&, ByteView) {
                inside = true;
                ++messages;
                if (stopped) ++after_stop;
                if (!entered.exchange(true)) std::this_thread::sleep_for(200ms);
                inside = false;
            });
            ctx.network.on_peer_disconnected([this](const PeerId&, CloseReason) { ++disconnects; });
        }
        Status start() override {
            stopped = false;
            return {};
        }
        void stop() override {
            if (inside) ++during_stop;
            stopped = true;
        }
    };

    Node server(server_config());
    Node client(client_config());
    auto* listening = server.add_subsystem(std::make_unique<Listening>());
    std::atomic<int> app_disconnects{0};
    server.on_peer_disconnected([&](const PeerId&, CloseReason) { ++app_disconnects; });
    ASSERT_OK(client.start());
    for (int run = 1; run <= 2; ++run) {
        listening->entered = false;
        ASSERT_OK(server.start());
        client.connect("127.0.0.1", server.listen_port());
        ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));
        for (int i = 0; i < 100; ++i)
            client.send(server.local_id(), MessageType::Typed, ByteView(std::string("hi")));
        ASSERT_TRUE(wait_for([&] { return listening->entered.load(); }));
        server.stop();

        EXPECT_EQ(listening->during_stop.load(), 0);
        EXPECT_EQ(listening->after_stop.load(), 0);
        EXPECT_EQ(listening->disconnects.load(), 0);
        EXPECT_EQ(app_disconnects.load(), run) << "the application's own run as long as the node does";
        ASSERT_TRUE(wait_for([&] { return client.peer_count() == 0; }));
    }
    client.stop();
}

// Every handler of a channel or a message type runs: a second one used to take the
// first one's place, against what the API says.
TEST(NodeTest, SeveralHandlersOfOneKindAllRun) {
    Node server(server_config());
    Node client(client_config());
    std::atomic<int> chat{0}, typed{0};
    for (int i = 0; i < 2; ++i) {
        server.on("chat", [&](const Peer&, ByteView) { ++chat; });
        server.on(MessageType::Typed, [&](const Peer&, ByteView) { ++typed; });
    }
    server.on_with_deadline(MessageType::Typed, [&](const Peer&, ByteView, Deadline) { ++typed; });
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; }));
    client.send(server.local_id(), "chat", ByteView(std::string("hi")));
    client.send(server.local_id(), MessageType::Typed, ByteView(std::string("hi")));
    EXPECT_TRUE(wait_for([&] { return chat.load() == 2 && typed.load() == 3; }));
}

// A bind that no other port would fix fails start() with the OS's reason and the
// address it was for, instead of a bare false.
TEST(NodeTest, StartReportsTheBindError) {
    NodeConfig config = server_config();
    config.bind_address = "192.0.2.1";   // TEST-NET-1: never an address of this host
    Node node(config);

    const Status started = node.start();
    ASSERT_FALSE(started);
    EXPECT_EQ(started.error(), Errc::address_not_available) << started.error().message();
    EXPECT_NE(started.error().message().find("192.0.2.1"), std::string::npos)
        << started.error().message();
    EXPECT_EQ(node.transports(), 0);
}

// start() on a running node is an error, not a silent second start.
TEST(NodeTest, StartTwiceIsAnInvalidState) {
    Node node(server_config());
    ASSERT_OK(node.start());
    EXPECT_EQ(node.start(), Errc::invalid_state);
    node.stop();
}

// A subsystem the application asked for that cannot start fails the node's
// start, and whatever came up goes down again: the subsystems started before it
// are stopped, the ones after it never started, the listeners are closed. Once
// the cause is gone the same node starts.
TEST(NodeTest, ASubsystemThatCannotStartFailsTheStart) {
    struct Recording final : Subsystem {
        std::atomic<int> starts{0}, stops{0}, events{0};
        bool fail = false;
        void attach(NodeContext& ctx) override {
            ctx.events.on<int>([this](const int&) { ++events; });
        }
        Status start() override {
            if (fail) return Error{Errc::address_in_use, "test: port taken"};
            ++starts;
            return {};
        }
        void stop() override { ++stops; }
    };

    Node node(server_config());
    auto* before = node.add_subsystem(std::make_unique<Recording>());
    auto* failing = node.add_subsystem(std::make_unique<Recording>());
    auto* after = node.add_subsystem(std::make_unique<Recording>());
    failing->fail = true;

    const Status started = node.start();
    ASSERT_FALSE(started);
    EXPECT_EQ(started.error(), Errc::address_in_use);
    EXPECT_EQ(started.error().message(), "test: port taken");
    EXPECT_EQ(before->starts.load(), 1);
    EXPECT_EQ(before->stops.load(), 1) << "what came up goes down again";
    EXPECT_EQ(failing->stops.load(), 0) << "a failed start() is not paired with stop()";
    EXPECT_EQ(after->starts.load(), 0);
    EXPECT_EQ(after->stops.load(), 0);
    EXPECT_EQ(node.transports(), 0) << "the listeners are closed";
    node.events().emit(1);
    EXPECT_EQ(before->events + failing->events + after->events, 0)
        << "nor does any of them hear anything, the ones never started included";

    failing->fail = false;
    ASSERT_OK(node.start());
    EXPECT_EQ(before->starts.load(), 2);
    EXPECT_EQ(failing->starts.load(), 1);
    EXPECT_EQ(after->starts.load(), 1);
    node.events().emit(1);
    EXPECT_EQ(before->events.load(), 1);
    EXPECT_EQ(failing->events.load(), 1);
    EXPECT_EQ(after->events.load(), 1);
    node.stop();
    EXPECT_EQ(before->stops.load(), 2);
    EXPECT_EQ(after->stops.load(), 1);
}

// Hostile / degenerate inputs are no-ops, not crashes.
TEST(NodeTest, RobustAgainstBadInputs) {
    // start() fails (returns false) when the bind address is not a local interface.
    {
        NodeConfig bad = server_config();
        bad.bind_address = "192.0.2.123";  // TEST-NET-1: never a local address
        Node node(bad);
        EXPECT_FALSE(node.start()) << "start() should fail on an un-bindable address";
    }

    // A live node tolerates sends to unknown peers and dials to dead ports.
    Node node(server_config());
    ASSERT_OK(node.start());
    EXPECT_NO_THROW(node.send(PeerId{}, "chat", ByteView(std::string("nobody"))));  // unknown id
    EXPECT_NO_THROW(node.broadcast("chat", ByteView(std::string("noone"))));        // zero peers
    EXPECT_NO_THROW(node.connect("127.0.0.1", 1));      // nothing listening on port 1
    EXPECT_NO_THROW(node.connect("127.0.0.1", 0));      // degenerate port
    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(node.peer_count(), 0u);
    node.stop();
}

// A datagram port another socket already serves is not this node's to listen on. Sharing it
// would succeed and leave the node deaf: on Windows the more specific bind, here another
// program's 127.0.0.1, gets every datagram that comes over loopback.
TEST(NodeTest, MovesOffAUdpPortSomebodyElseServes) {
    const test::UdpEnd other;
    const uint16_t taken = other.port();

    NodeConfig config = client_config();
    config.enable_listen = true;
    config.enable_tcp    = false;
    config.enable_udp    = true;
    config.listen_port   = taken;
    config.bind_address  = "";  // every interface, so not the same address as `other`
    Node node(config);
    ASSERT_OK(node.start());
    EXPECT_NE(node.listen_port(), taken);

    node.stop();
}

// A dual-stack listener ("::") is reachable over BOTH IPv4 and IPv6 loopback on
// the same port — the core of restored dual-stack support.
TEST(NodeTest, DualStackListenerAcceptsV4AndV6) {
    NodeConfig scfg;
    scfg.listen_port = 0;          // ephemeral
    scfg.bind_address = "::";      // dual-stack wildcard
    scfg.security = NodeConfig::Security::Noise;
    scfg.protocol = librats_test::test_protocol();  // must match the clients below
    Node server(scfg);
    ASSERT_OK(server.start()) << "dual-stack listener failed to bind";
    const uint16_t port = server.listen_port();
    ASSERT_NE(port, 0);

    // IPv4 dial reaches the dual-stack (IPv6) socket via IPv4-mapping.
    Node clientV4(client_config());
    ASSERT_OK(clientV4.start());
    clientV4.connect("127.0.0.1", port);
    ASSERT_TRUE(wait_for([&] { return clientV4.peer_count() == 1; }))
        << "IPv4 dial to dual-stack listener did not establish";

    // IPv6 dial reaches the same socket natively. Skip only if the host has no
    // IPv6 loopback at all (rare; then the IPv4 path above already proved dual-stack).
    const auto loop = degitx::async::EventLoop::create().value();
    const bool have_v6 = degitx::net::TcpListener::listen(
                             *loop, {.ip = IpAddress::loopback(IpFamily::v6), .port = 0}).has_value();
    if (!have_v6) {
        clientV4.stop();
        server.stop();
        GTEST_SKIP() << "host has no IPv6 loopback; verified the IPv4-mapped path only";
    }

    Node clientV6(client_config());
    ASSERT_OK(clientV6.start());
    clientV6.connect("::1", port);
    ASSERT_TRUE(wait_for([&] { return clientV6.peer_count() == 1; }))
        << "IPv6 dial to dual-stack listener did not establish";

    ASSERT_TRUE(wait_for([&] { return server.peer_count() == 2; }))
        << "server should hold both the IPv4 and IPv6 peers";

    clientV6.stop();
    clientV4.stop();
    server.stop();
}

// The sender of a tagged live message hears what became of it, over either
// transport, at the handlers for its type only; an untagged one is not told of.
class NodeLiveOutcomeTest : public ::testing::TestWithParam<TransportKind> {};

TEST_P(NodeLiveOutcomeTest, TheSenderHearsATaggedLiveMessageWasDelivered) {
    NodeConfig sc = server_config();
    NodeConfig cc = client_config();
    cc.enable_udp = GetParam() == TransportKind::Udp;
    cc.enable_tcp = GetParam() == TransportKind::Tcp;
    cc.preferred_transport = GetParam();
    Node server(sc);
    Node client(cc);

    std::atomic<int> received{0};
    server.on("video", [&](const Peer&, ByteView) { received++; });
    std::mutex mu;
    std::vector<std::pair<uint64_t, bool>> outcomes;
    std::atomic<int> other_type{0};
    client.on_live_outcome(MessageType::App, [&](const Peer& peer, uint64_t tag, bool delivered) {
        EXPECT_EQ(peer.id(), server.local_id());
        std::lock_guard<std::mutex> l(mu);
        outcomes.emplace_back(tag, delivered);
    });
    client.on_live_outcome(MessageType::Media, [&](const Peer&, uint64_t, bool) { other_type++; });

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));
    const auto infos = client.peers();
    ASSERT_EQ(infos.size(), 1u);
    ASSERT_EQ(infos[0].transport, GetParam());

    SendOptions tagged;
    tagged.lifetime = 2s;
    tagged.tag      = 77;
    client.send(server.local_id(), "video", ByteView(big_payload(50'000)), tagged);
    client.send(server.local_id(), "video", ByteView(std::string("untagged")), SendOptions{2s});
    ASSERT_TRUE(wait_for([&] {
        std::lock_guard<std::mutex> l(mu);
        return !outcomes.empty() && received.load() == 2;
    }));
    std::this_thread::sleep_for(50ms);   // nothing more comes
    {
        std::lock_guard<std::mutex> l(mu);
        ASSERT_EQ(outcomes.size(), 1u);
        EXPECT_EQ(outcomes[0].first, 77u);
        EXPECT_TRUE(outcomes[0].second);
    }
    EXPECT_EQ(other_type.load(), 0);

    client.stop();
    server.stop();
}

INSTANTIATE_TEST_SUITE_P(Transport, NodeLiveOutcomeTest,
                         ::testing::Values(TransportKind::Udp, TransportKind::Tcp),
                         [](const auto& param_info) { return std::string(to_string(param_info.param)); });

// A handler that asks for deadlines hears a live message's — over UDP, which
// carries the time it has left; TCP does not — and none for a reliable one.
TEST_P(NodeLiveOutcomeTest, AHandlerHearsWhenALiveMessageIsDue) {
    NodeConfig cc = client_config();
    cc.enable_udp = GetParam() == TransportKind::Udp;
    cc.enable_tcp = GetParam() == TransportKind::Tcp;
    cc.preferred_transport = GetParam();
    Node server(server_config());
    Node client(cc);

    std::mutex mu;
    std::vector<std::pair<std::string, Deadline>> received;
    server.on_with_deadline(MessageType::Media, [&](const Peer&, ByteView bytes, Deadline deadline) {
        std::lock_guard<std::mutex> l(mu);
        received.emplace_back(std::string(bytes.begin(), bytes.end()), deadline);
    });
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));

    client.send(server.local_id(), MessageType::Media, ByteView(std::string("reliable")));
    const Deadline due = std::chrono::steady_clock::now() + 2s;
    client.send(server.local_id(), MessageType::Media, ByteView(std::string("live")), SendOptions{2s});
    ASSERT_TRUE(wait_for([&] {
        std::lock_guard<std::mutex> l(mu);
        return received.size() == 2;
    }));
    std::lock_guard<std::mutex> l(mu);
    std::sort(received.begin(), received.end());   // the two need not keep their order
    EXPECT_EQ(received[0].first, "live");
    if (GetParam() == TransportKind::Udp) {
        EXPECT_LT(std::chrono::abs(received[0].second - due), 50ms);
    } else {
        EXPECT_EQ(received[0].second, Deadline{});
    }
    EXPECT_EQ(received[1].first, "reliable");
    EXPECT_EQ(received[1].second, Deadline{});

    client.stop();
    server.stop();
}

// Over TCP the figures of a path are the kernel's, which only Linux gives; elsewhere a sample says
// that nothing was measured.
TEST(NodeTest, PathStatsOverTcpAreTheKernels) {
    NodeConfig config = server_config();
    config.enable_udp = false;
    Node server(config);
    config.enable_listen = false;
    config.path_sample_ms = 20;
    Node client(config);
    std::atomic<size_t> received{0};
    server.on("bulk", [&](const Peer&, ByteView data) { received += data.size(); });
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; }));

    const Bytes data(256 * 1024, 7);
    client.send(server.local_id(), "bulk", ByteView(data));
    ASSERT_TRUE(wait_for([&] { return received == data.size(); }));
#if defined(__linux__)
    ASSERT_TRUE(wait_for([&] {
        const auto path = client.path_stats(server.local_id());
        return path && path->bytes_delivered >= data.size() && path->bytes_in_flight == 0;
    }));
    const PathStats path = *client.path_stats(server.local_id());
    EXPECT_TRUE(path.valid);
    EXPECT_LT(path.bytes_delivered, data.size() + 64 * 1024); // the handshake and the framing
    EXPECT_EQ(path.queued_bytes, 0u);
    EXPECT_GT(path.srtt_us, 0u);
    EXPECT_LE(path.min_rtt_us, 10'000'000u);
    // The loopback carries more than 8 Mbit/s: bits, not bytes or kilobits.
    EXPECT_GT(path.bandwidth_bps, 8'000'000u);
#else
    ASSERT_TRUE(wait_for([&] { return client.path_stats(server.local_id()).has_value(); }));
    EXPECT_EQ(client.path_stats(server.local_id())->srtt_us, 0u);
#endif
}
