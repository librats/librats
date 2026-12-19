#include <gtest/gtest.h>
#include "test_status.h"
#include "test_paths.h"
#include "test_raw_peer.h"

#include "librats/node/node.h"
#include "librats/subsystems/pubsub.h"

#include <algorithm>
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
bool wait_for(Pred pred, std::chrono::milliseconds timeout = 10s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(1ms);
    }
    return pred();
}

std::string str(ByteView v) { return std::string(reinterpret_cast<const char*>(v.data()), v.size()); }

NodeConfig listening_config() {
    NodeConfig c;
    c.bind_address = "127.0.0.1";
    c.security = NodeConfig::Security::Noise;
    c.protocol = librats_test::test_protocol();
    return c;
}
NodeConfig dialing_config() {
    NodeConfig c = listening_config();
    c.enable_listen = false;
    return c;
}

struct PubSubNode {
    Node node;
    PubSub* ps;
    explicit PubSubNode(NodeConfig cfg, PubSub::Config ps_cfg = {}) : node(std::move(cfg)) {
        auto sub = std::make_unique<PubSub>(ps_cfg);
        ps = sub.get();
        node.add_subsystem(std::move(sub));
    }
};

// A GossipSub config with a fast heartbeat so mesh formation and IHAVE/IWANT
// gossip converge within a test's patience.
PubSub::Config fast_gossip() {
    PubSub::Config c;
    c.heartbeat_interval = std::chrono::milliseconds(50);
    return c;
}

} // namespace

// A message published on one node reaches a subscriber on another.
TEST(PubSubTest, DeliversAcrossPeers) {
    PubSubNode server(listening_config());
    PubSubNode client(dialing_config());

    std::mutex mu;
    std::string got_topic, got_data;
    PeerId got_from;
    client.ps->subscribe("weather", [&](const PeerId& from, const std::string& topic, ByteView data) {
        std::lock_guard<std::mutex> lock(mu);
        got_from = from; got_topic = topic; got_data = str(data);
    });

    ASSERT_OK(server.node.start());
    ASSERT_OK(client.node.start());
    client.node.connect("127.0.0.1", server.node.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.node.peer_count() == 1 && client.node.peer_count() == 1; }));

    // The server must learn the client subscribed to "weather" before publishing.
    ASSERT_TRUE(wait_for([&] { return server.ps->peers_for_topic("weather").size() == 1; }))
        << "subscription did not propagate";

    server.ps->publish("weather", ByteView(std::string("sunny")));

    ASSERT_TRUE(wait_for([&] { std::lock_guard<std::mutex> l(mu); return got_data == "sunny"; }))
        << "message not delivered";
    {
        std::lock_guard<std::mutex> lock(mu);
        EXPECT_EQ(got_topic, "weather");
        EXPECT_EQ(got_from, server.node.local_id());  // origin is the publisher
    }

    client.node.stop();
    server.node.stop();
}

// The subscriptions are the application's and outlive a run of the node; the peers
// known from that run do not.
TEST(PubSubTest, ARestartKeepsTopicsButNotPeers) {
    PubSubNode server(listening_config());
    PubSubNode client(dialing_config());
    server.ps->subscribe("weather", [](const PeerId&, const std::string&, ByteView) {});
    client.ps->subscribe("weather", [](const PeerId&, const std::string&, ByteView) {});

    ASSERT_OK(client.node.start());
    for (int run = 0; run < 2; ++run) {
        ASSERT_OK(server.node.start());
        EXPECT_TRUE(server.ps->peers_for_topic("weather").empty()) << "run " << run;
        EXPECT_TRUE(server.ps->is_subscribed("weather"));
        client.node.connect("127.0.0.1", server.node.listen_port());
        ASSERT_TRUE(wait_for([&] { return server.ps->peers_for_topic("weather").size() == 1; }))
            << "run " << run;
        server.node.stop();
        EXPECT_TRUE(server.ps->peers_for_topic("weather").empty()) << "run " << run;
        EXPECT_TRUE(server.ps->mesh_peers("weather").empty()) << "run " << run;
        ASSERT_TRUE(wait_for([&] { return client.node.peer_count() == 0; }));
    }
    client.node.stop();
}

// Only peers subscribed to a topic receive its messages.
TEST(PubSubTest, RespectsSubscriptions) {
    PubSubNode hub(listening_config());
    PubSubNode a(dialing_config());
    PubSubNode b(dialing_config());

    std::atomic<int> got_a{0}, got_b{0};
    a.ps->subscribe("sports", [&](const PeerId&, const std::string&, ByteView) { got_a++; });
    b.ps->subscribe("music",  [&](const PeerId&, const std::string&, ByteView) { got_b++; });

    ASSERT_OK(hub.node.start());
    ASSERT_OK(a.node.start());
    ASSERT_OK(b.node.start());
    a.node.connect("127.0.0.1", hub.node.listen_port());
    b.node.connect("127.0.0.1", hub.node.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.node.peer_count() == 2; }));
    ASSERT_TRUE(wait_for([&] {
        return hub.ps->peers_for_topic("sports").size() == 1 &&
               hub.ps->peers_for_topic("music").size() == 1;
    }));

    hub.ps->publish("sports", ByteView(std::string("goal")));
    ASSERT_TRUE(wait_for([&] { return got_a.load() == 1; }));

    // b is not subscribed to "sports" — give it time to (not) arrive.
    std::this_thread::sleep_for(150ms);
    EXPECT_EQ(got_b.load(), 0);

    a.node.stop();
    b.node.stop();
    hub.node.stop();
}

// A subscribed hub relays a publish among its mesh (a → hub → b). The hub is in
// the topic mesh with b, so a message it receives is forwarded along that mesh.
// (Only subscribed mesh members relay — an UNsubscribed node never carries topic
// traffic, which is correct GossipSub behaviour, not a gap.)
TEST(PubSubTest, ForwardsAmongSubscribers) {
    PubSubNode hub(listening_config());
    PubSubNode a(dialing_config());
    PubSubNode b(dialing_config());

    std::atomic<int> got_hub{0}, got_b{0};
    hub.ps->subscribe("news", [&](const PeerId&, const std::string&, ByteView d) { if (str(d) == "hello") got_hub++; });
    b.ps->subscribe("news",   [&](const PeerId&, const std::string&, ByteView d) { if (str(d) == "hello") got_b++; });

    ASSERT_OK(hub.node.start());
    ASSERT_OK(a.node.start());
    ASSERT_OK(b.node.start());
    a.node.connect("127.0.0.1", hub.node.listen_port());
    b.node.connect("127.0.0.1", hub.node.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.node.peer_count() == 2; }));
    // a must see hub subscribed (to send it the publish); hub must see b subscribed.
    ASSERT_TRUE(wait_for([&] {
        return a.ps->peers_for_topic("news").size() == 1 &&
               hub.ps->peers_for_topic("news").size() == 1;
    }));

    a.ps->publish("news", ByteView(std::string("hello")));
    ASSERT_TRUE(wait_for([&] { return got_hub.load() == 1 && got_b.load() == 1; }))
        << "hub=" << got_hub.load() << " b=" << got_b.load();

    a.node.stop();
    b.node.stop();
    hub.node.stop();
}

// Two mutually-subscribed peers graft each other into the topic mesh.
TEST(PubSubTest, FormsMeshBetweenSubscribers) {
    PubSubNode server(listening_config(), fast_gossip());
    PubSubNode client(dialing_config(), fast_gossip());

    server.ps->subscribe("chat", [](const PeerId&, const std::string&, ByteView) {});
    client.ps->subscribe("chat", [](const PeerId&, const std::string&, ByteView) {});

    ASSERT_OK(server.node.start());
    ASSERT_OK(client.node.start());
    client.node.connect("127.0.0.1", server.node.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.node.peer_count() == 1 && client.node.peer_count() == 1; }));

    // Each side grafts the other once it learns of the shared subscription.
    ASSERT_TRUE(wait_for([&] {
        return server.ps->mesh_peers("chat").size() == 1 &&
               client.ps->mesh_peers("chat").size() == 1;
    })) << "mesh did not form";
    EXPECT_EQ(server.ps->mesh_peers("chat").front(), client.node.local_id());
    EXPECT_EQ(client.ps->mesh_peers("chat").front(), server.node.local_id());

    client.node.stop();
    server.node.stop();
}

// With the mesh disabled (degree 0) there is no eager push, so a published
// message can only reach a subscriber through the lazy IHAVE → IWANT pull path.
TEST(PubSubTest, LazyPullDeliversWithoutMesh) {
    PubSub::Config no_mesh = fast_gossip();
    no_mesh.mesh_low = no_mesh.mesh_target = no_mesh.mesh_high = 0;  // never graft → empty mesh
    no_mesh.gossip_factor = 16;                                     // but gossip IHAVE widely

    PubSubNode server(listening_config(), no_mesh);
    PubSubNode client(dialing_config(), no_mesh);

    std::mutex mu;
    std::string got;
    client.ps->subscribe("feed", [&](const PeerId&, const std::string&, ByteView d) {
        std::lock_guard<std::mutex> l(mu); got = str(d);
    });
    server.ps->subscribe("feed", [](const PeerId&, const std::string&, ByteView) {});  // so it emits IHAVE

    ASSERT_OK(server.node.start());
    ASSERT_OK(client.node.start());
    client.node.connect("127.0.0.1", server.node.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.ps->peers_for_topic("feed").size() == 1; }));
    // Sanity: the mesh really is empty, so eager push cannot be the delivery path.
    ASSERT_TRUE(server.ps->mesh_peers("feed").empty());

    server.ps->publish("feed", ByteView(std::string("pulled")));

    ASSERT_TRUE(wait_for([&] { std::lock_guard<std::mutex> l(mu); return got == "pulled"; }))
        << "lazy IHAVE/IWANT pull did not deliver the message";

    client.node.stop();
    server.node.stop();
}

// After unsubscribe, the peer stops being a topic member and no longer receives
// publishes for it.
TEST(PubSubTest, UnsubscribeStopsDelivery) {
    PubSubNode server(listening_config(), fast_gossip());
    PubSubNode client(dialing_config(), fast_gossip());

    std::atomic<int> got{0};
    client.ps->subscribe("live", [&](const PeerId&, const std::string&, ByteView) { got++; });

    ASSERT_OK(server.node.start());
    ASSERT_OK(client.node.start());
    client.node.connect("127.0.0.1", server.node.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.ps->peers_for_topic("live").size() == 1; }));

    // First publish gets through while subscribed.
    server.ps->publish("live", ByteView(std::string("1")));
    ASSERT_TRUE(wait_for([&] { return got.load() == 1; }));

    // Unsubscribe and wait for the server to drop the client as a topic member.
    client.ps->unsubscribe("live");
    ASSERT_TRUE(wait_for([&] { return server.ps->peers_for_topic("live").empty(); }))
        << "unsubscribe did not propagate";

    server.ps->publish("live", ByteView(std::string("2")));
    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(got.load(), 1) << "message delivered after unsubscribe";

    client.node.stop();
    server.node.stop();
}

// Every distinct message on a meshed topic is delivered exactly once — no loss,
// no duplicates (exercises the (origin,seqno) dedup over a burst).
TEST(PubSubTest, DeliversBurstExactlyOnce) {
    PubSubNode server(listening_config(), fast_gossip());
    PubSubNode client(dialing_config(), fast_gossip());

    std::mutex mu;
    std::vector<std::string> received;
    client.ps->subscribe("burst", [&](const PeerId&, const std::string&, ByteView d) {
        std::lock_guard<std::mutex> l(mu); received.push_back(str(d));
    });
    server.ps->subscribe("burst", [](const PeerId&, const std::string&, ByteView) {});

    ASSERT_OK(server.node.start());
    ASSERT_OK(client.node.start());
    client.node.connect("127.0.0.1", server.node.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.ps->mesh_peers("burst").size() == 1; }));

    constexpr int N = 50;
    for (int i = 0; i < N; ++i) server.ps->publish("burst", ByteView(std::to_string(i)));

    ASSERT_TRUE(wait_for([&] { std::lock_guard<std::mutex> l(mu); return received.size() >= N; }))
        << "not all messages delivered";
    std::this_thread::sleep_for(150ms);  // give any duplicates a chance to arrive
    {
        std::lock_guard<std::mutex> l(mu);
        EXPECT_EQ(received.size(), static_cast<size_t>(N)) << "duplicate or extra deliveries";
        std::sort(received.begin(), received.end());
        received.erase(std::unique(received.begin(), received.end()), received.end());
        EXPECT_EQ(received.size(), static_cast<size_t>(N)) << "missing distinct messages";
    }

    client.node.stop();
    server.node.stop();
}

// A REJECT validator drops a message before delivery; ACCEPT lets it through.
TEST(PubSubTest, ValidatorRejectsMessages) {
    PubSubNode server(listening_config(), fast_gossip());
    PubSubNode client(dialing_config(), fast_gossip());

    std::mutex mu;
    std::vector<std::string> delivered;
    client.ps->subscribe("guarded", [&](const PeerId&, const std::string&, ByteView d) {
        std::lock_guard<std::mutex> l(mu); delivered.push_back(str(d));
    });
    client.ps->set_validator("guarded", [](const PeerId&, const std::string&, ByteView d) {
        return str(d) == "bad" ? ValidationResult::Reject : ValidationResult::Accept;
    });

    ASSERT_OK(server.node.start());
    ASSERT_OK(client.node.start());
    client.node.connect("127.0.0.1", server.node.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.ps->peers_for_topic("guarded").size() == 1; }));

    server.ps->publish("guarded", ByteView(std::string("bad")));
    server.ps->publish("guarded", ByteView(std::string("good")));

    // "good" must arrive; "bad" must be rejected at the validator and never delivered.
    ASSERT_TRUE(wait_for([&] {
        std::lock_guard<std::mutex> l(mu);
        return std::find(delivered.begin(), delivered.end(), "good") != delivered.end();
    }));
    {
        std::lock_guard<std::mutex> l(mu);
        EXPECT_EQ(std::find(delivered.begin(), delivered.end(), "bad"), delivered.end());
    }

    client.node.stop();
    server.node.stop();
}

// The wire format of pubsub.h, byte for byte, against a peer that has no PubSub of its own.
TEST(PubSubTest, TheWireFormatIsTheOneDocumented) {
    using namespace librats::test;
    PubSubNode sub(RawPeer::config(), fast_gossip());
    std::mutex mu;
    std::string got;
    sub.ps->subscribe("news", [&](const PeerId&, const std::string&, ByteView data) {
        std::lock_guard<std::mutex> lock(mu);
        got = str(data);
    });
    ASSERT_OK(sub.node.start());

    RawPeer raw(MessageType::Gossip);
    raw.connect(sub.node);
    const Bytes news = hex("0004") + ascii("news");
    EXPECT_EQ(raw.next(), hex("01") + news) << "SUBSCRIBE";
    raw.send(sub.node, hex("01") + news);
    EXPECT_EQ(raw.next(), hex("03") + news) << "GRAFT";

    sub.ps->publish("news", ByteView(std::string("hi")));
    const Bytes published = raw.next_op(0, 0x00);
    ASSERT_EQ(published.size(), 1u + 40u + news.size() + 2u);
    const Bytes id = slice(published, 1, 40);
    EXPECT_EQ(slice(id, 0, 32), bytes_of(sub.node.local_id()));
    EXPECT_EQ(slice(published, 41, 8), news + ascii("hi"));

    // Asked for by its id, the message comes again as it was.
    raw.send(sub.node, hex("06 0001") + id);
    EXPECT_EQ(raw.next_op(0, 0x00), published);

    raw.send(sub.node, hex("00") + bytes_of(raw.id()) + hex("0102030405060708") + news + ascii("yo"));
    EXPECT_TRUE(wait_for([&] { std::lock_guard<std::mutex> lock(mu); return got == "yo"; }));

    const Bytes unseen = bytes_of(raw.id()) + hex("0102030405060709");
    raw.send(sub.node, hex("05") + news + hex("0001") + unseen);
    EXPECT_EQ(raw.next_op(0, 0x06), hex("06 0001") + unseen) << "IWANT";
    sub.node.stop();
}

// A topic's length travels as a u16. A longer name used to go out with its length cut down,
// and the rest of the name taken for the message.
TEST(PubSubTest, ATopicTooLongForTheWireIsRefused) {
    using namespace librats::test;
    const std::string longest(PubSub::kMaxTopicSize, 't');
    const std::string too_long = longest + "t";
    PubSubNode sub(RawPeer::config());
    sub.ps->subscribe(too_long, [](const PeerId&, const std::string&, ByteView) {});
    sub.ps->subscribe(longest, [](const PeerId&, const std::string&, ByteView) {});
    EXPECT_FALSE(sub.ps->is_subscribed(too_long));
    ASSERT_OK(sub.node.start());

    RawPeer raw(MessageType::Gossip);
    raw.connect(sub.node);
    const Bytes topic = hex("ffff") + ascii(longest);
    EXPECT_EQ(raw.next(), hex("01") + topic) << "the first thing said is about the topic that fits";
    raw.send(sub.node, hex("01") + topic);
    EXPECT_EQ(raw.next(), hex("03") + topic);
    sub.ps->publish(too_long, ByteView(std::string("x")));
    sub.ps->publish(longest, ByteView(std::string("y")));
    const Bytes published = raw.next_op(0, 0x00);
    EXPECT_EQ(slice(published, 41, topic.size() + 1), topic + ascii("y"));
    sub.node.stop();
}
