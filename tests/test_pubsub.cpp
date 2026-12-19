// PubSub: among nodes, and against a peer that speaks its messages by hand.

#include "librats/node/node.h"
#include "librats/subsystems/pubsub.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "test_bytes.h"
#include "test_meddled_network.h"
#include "test_paths.h"
#include "test_raw_peer.h"
#include "test_status.h"

using namespace librats;
using namespace std::chrono_literals;

namespace {

template <typename Pred>
bool wait_for(Pred pred, std::chrono::milliseconds timeout = 10s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(1ms);
    }
    return pred();
}

std::string str(ByteView v) {
    return std::string(reinterpret_cast<const char*>(v.data()), v.size());
}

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
    client.ps->subscribe("weather",
                         [&](const PeerId& from, const std::string& topic, ByteView data) {
                             std::lock_guard<std::mutex> lock(mu);
                             got_from = from;
                             got_topic = topic;
                             got_data = str(data);
                         });

    ASSERT_OK(server.node.start());
    ASSERT_OK(client.node.start());
    client.node.connect("127.0.0.1", server.node.listen_port());
    ASSERT_TRUE(
        wait_for([&] { return server.node.peer_count() == 1 && client.node.peer_count() == 1; }));

    // The server must learn the client subscribed to "weather" before publishing.
    ASSERT_TRUE(wait_for([&] { return server.ps->peers_for_topic("weather").size() == 1; }))
        << "subscription did not propagate";

    server.ps->publish("weather", ByteView(std::string("sunny")));

    ASSERT_TRUE(wait_for([&] {
        std::lock_guard<std::mutex> l(mu);
        return got_data == "sunny";
    })) << "message not delivered";
    {
        std::lock_guard<std::mutex> lock(mu);
        EXPECT_EQ(got_topic, "weather");
        EXPECT_EQ(got_from, server.node.local_id()); // origin is the publisher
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
    b.ps->subscribe("music", [&](const PeerId&, const std::string&, ByteView) { got_b++; });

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
    hub.ps->subscribe("news", [&](const PeerId&, const std::string&, ByteView d) {
        if (str(d) == "hello") {
            got_hub++;
        }
    });
    b.ps->subscribe("news", [&](const PeerId&, const std::string&, ByteView d) {
        if (str(d) == "hello") {
            got_b++;
        }
    });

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
    ASSERT_TRUE(
        wait_for([&] { return server.node.peer_count() == 1 && client.node.peer_count() == 1; }));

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
    no_mesh.mesh_low = no_mesh.mesh_target = no_mesh.mesh_high = 0; // never graft → empty mesh
    no_mesh.gossip_factor = 16;                                     // but gossip IHAVE widely

    PubSubNode server(listening_config(), no_mesh);
    PubSubNode client(dialing_config(), no_mesh);

    std::mutex mu;
    std::string got;
    client.ps->subscribe("feed", [&](const PeerId&, const std::string&, ByteView d) {
        std::lock_guard<std::mutex> l(mu);
        got = str(d);
    });
    server.ps->subscribe("feed",
                         [](const PeerId&, const std::string&, ByteView) {}); // so it emits IHAVE

    ASSERT_OK(server.node.start());
    ASSERT_OK(client.node.start());
    client.node.connect("127.0.0.1", server.node.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.ps->peers_for_topic("feed").size() == 1; }));
    // Sanity: the mesh really is empty, so eager push cannot be the delivery path.
    ASSERT_TRUE(server.ps->mesh_peers("feed").empty());

    server.ps->publish("feed", ByteView(std::string("pulled")));

    ASSERT_TRUE(wait_for([&] {
        std::lock_guard<std::mutex> l(mu);
        return got == "pulled";
    })) << "lazy IHAVE/IWANT pull did not deliver the message";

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
        std::lock_guard<std::mutex> l(mu);
        received.push_back(str(d));
    });
    server.ps->subscribe("burst", [](const PeerId&, const std::string&, ByteView) {});

    ASSERT_OK(server.node.start());
    ASSERT_OK(client.node.start());
    client.node.connect("127.0.0.1", server.node.listen_port());
    ASSERT_TRUE(wait_for([&] { return server.ps->mesh_peers("burst").size() == 1; }));

    constexpr int N = 50;
    for (int i = 0; i < N; ++i) {
        server.ps->publish("burst", ByteView(std::to_string(i)));
    }

    ASSERT_TRUE(wait_for([&] {
        std::lock_guard<std::mutex> l(mu);
        return received.size() >= N;
    })) << "not all messages delivered";
    std::this_thread::sleep_for(150ms); // give any duplicates a chance to arrive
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
        std::lock_guard<std::mutex> l(mu);
        delivered.push_back(str(d));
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

    raw.send(sub.node,
             hex("00") + bytes_of(raw.id()) + hex("0102030405060708") + news + ascii("yo"));
    EXPECT_TRUE(wait_for([&] {
        std::lock_guard<std::mutex> lock(mu);
        return got == "yo";
    }));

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

namespace {

using librats::test::ascii;
using librats::test::bytes_of;
using librats::test::hex;
using librats::test::Meddled;
using librats::test::MeddledNetwork;
using librats::test::RawPeer;
using librats::test::slice;
using librats::test::operator+;

// What a test's peer says, or is told. `n` numbers the peer's messages.
Bytes topic_message(const char* op, const std::string& topic) {
    Bytes message = hex(op);
    message.push_back(static_cast<uint8_t>(topic.size() >> 8));
    message.push_back(static_cast<uint8_t>(topic.size()));
    return message + ascii(topic);
}
Bytes message_id(const PeerId& origin, uint8_t n) {
    return bytes_of(origin) + hex("00000000000000") + Bytes{n};
}
Bytes published(const PeerId& origin, uint8_t n, const std::string& topic,
                const std::string& data) {
    return hex("00") + message_id(origin, n) + topic_message("", topic) + ascii(data);
}

// What was delivered for a topic, in order.
class Inbox {
public:
    PubSub::Handler handler() {
        return [this](const PeerId&, const std::string&, ByteView data) {
            const std::lock_guard<std::mutex> lock(mutex_);
            got_.push_back(str(data));
        };
    }
    std::vector<std::string> got() {
        const std::lock_guard<std::mutex> lock(mutex_);
        return got_;
    }

private:
    std::mutex mutex_;
    std::vector<std::string> got_;
};
using Got = std::vector<std::string>;

} // namespace

// What was said on the link that went may be lost: our topics, our place in each other's mesh,
// and the messages themselves.
TEST(PubSubTest, APeerOnANewLinkIsToldAgain) {
    MeddledNetwork network;
    Node node(RawPeer::config());
    auto& pubsub = node.add_subsystem(std::make_unique<Meddled<PubSub>>(network))->subsystem;
    pubsub.subscribe("news", [](const PeerId&, const std::string&, ByteView) {});
    ASSERT_OK(node.start());
    RawPeer peer(MessageType::Gossip);
    ASSERT_NO_FATAL_FAILURE(peer.connect(node));
    EXPECT_EQ(peer.next(), topic_message("01", "news"));
    peer.send(node, topic_message("01", "news"));
    EXPECT_EQ(peer.next(), topic_message("03", "news"));
    pubsub.publish("news", ByteView(std::string("hi")));
    const Bytes message = peer.next();

    ASSERT_TRUE(network.rerouted) << "nobody listens";
    network.rerouted(*node.peer(peer.id()));
    EXPECT_EQ(peer.next(), topic_message("01", "news")) << "SUBSCRIBE";
    EXPECT_EQ(peer.next(), topic_message("03", "news")) << "GRAFT";
    EXPECT_EQ(peer.next(), topic_message("05", "news") + hex("0001") + slice(message, 1, 40))
        << "IHAVE";
    node.stop();
}

// A message can be large, and its id is short.
TEST(PubSubTest, AMessageAskedForManyTimesOverIsSentOnce) {
    PubSubNode sub(RawPeer::config());
    sub.ps->subscribe("news", [](const PeerId&, const std::string&, ByteView) {});
    ASSERT_OK(sub.node.start());
    RawPeer peer(MessageType::Gossip);
    ASSERT_NO_FATAL_FAILURE(peer.connect(sub.node));
    EXPECT_EQ(peer.next(), topic_message("01", "news"));
    peer.send(sub.node, published(peer.id(), 1, "news", "hi"));
    peer.send(sub.node, published(peer.id(), 2, "news", "ho"));

    const Bytes first = message_id(peer.id(), 1);
    const Bytes second = message_id(peer.id(), 2);
    peer.send(sub.node, hex("06 0005") + first + first + second + first + second);
    EXPECT_EQ(peer.next(), published(peer.id(), 1, "news", "hi"));
    EXPECT_EQ(peer.next(), published(peer.id(), 2, "news", "ho"));
    EXPECT_EQ(peer.next(200ms), Bytes{});
    sub.node.stop();
}

TEST(PubSubTest, APeerWithoutRoomIsNotSentWhatItAskedFor) {
    MeddledNetwork network;
    Node node(RawPeer::config());
    auto& pubsub = node.add_subsystem(std::make_unique<Meddled<PubSub>>(network))->subsystem;
    pubsub.subscribe("news", [](const PeerId&, const std::string&, ByteView) {});
    ASSERT_OK(node.start());
    RawPeer peer(MessageType::Gossip);
    ASSERT_NO_FATAL_FAILURE(peer.connect(node));
    EXPECT_EQ(peer.next(), topic_message("01", "news"));
    const Bytes message = published(peer.id(), 1, "news", "hi");
    peer.send(node, message);

    network.room = false;
    const Bytes wanted = hex("06 0001") + message_id(peer.id(), 1);
    peer.send(node, wanted);
    EXPECT_EQ(peer.next(200ms), Bytes{});
    network.room = true;
    peer.send(node, wanted);
    EXPECT_EQ(peer.next(), message) << "it may ask again";
    node.stop();
}

// A neighbour offers a message for a few heartbeats: until then its id is not forgotten, however
// many came after it.
TEST(PubSubTest, AMessageIsDeliveredOnceHoweverManyFollow) {
    PubSub::Config config;
    config.seen_limit = 4;
    PubSubNode sub(RawPeer::config(), config);
    Inbox inbox;
    sub.ps->subscribe("news", inbox.handler());
    ASSERT_OK(sub.node.start());
    RawPeer peer(MessageType::Gossip);
    ASSERT_NO_FATAL_FAILURE(peer.connect(sub.node));
    for (uint8_t n = 1; n <= 20; ++n) {
        peer.send(sub.node, published(peer.id(), n, "news", "x"));
    }
    peer.send(sub.node, published(peer.id(), 1, "news", "again"));
    peer.send(sub.node, published(peer.id(), 21, "news", "last"));
    ASSERT_TRUE(wait_for([&] {
        const Got got = inbox.got();
        return !got.empty() && got.back() == "last";
    }));
    EXPECT_EQ(inbox.got().size(), 21u);
    sub.node.stop();
}

// After that, ids beyond the limit are.
TEST(PubSubTest, IdsAreForgottenInTheEnd) {
    PubSub::Config config;
    config.seen_limit = 2;
    config.heartbeat_interval = 10ms;
    PubSubNode sub(RawPeer::config(), config);
    Inbox inbox;
    sub.ps->subscribe("news", inbox.handler());
    ASSERT_OK(sub.node.start());
    RawPeer peer(MessageType::Gossip);
    ASSERT_NO_FATAL_FAILURE(peer.connect(sub.node));
    for (uint8_t n = 1; n <= 3; ++n) {
        peer.send(sub.node, published(peer.id(), n, "news", std::to_string(n)));
    }
    ASSERT_TRUE(wait_for([&] { return inbox.got().size() == 3; }));
    std::this_thread::sleep_for(500ms);
    peer.send(sub.node, published(peer.id(), 3, "news", "3")); // still one of the last two
    peer.send(sub.node, published(peer.id(), 1, "news", "1"));
    ASSERT_TRUE(wait_for([&] { return inbox.got().size() == 4; }));
    EXPECT_EQ(inbox.got(), (Got{"1", "2", "3", "1"}));
    sub.node.stop();
}

// Only we speak in our name: what comes back as ours is an echo, or a forgery.
TEST(PubSubTest, AMessageInOurNameIsNotTaken) {
    PubSubNode sub(RawPeer::config());
    Inbox inbox;
    sub.ps->subscribe("news", inbox.handler());
    ASSERT_OK(sub.node.start());
    RawPeer peer(MessageType::Gossip);
    ASSERT_NO_FATAL_FAILURE(peer.connect(sub.node));
    peer.send(sub.node, published(sub.node.local_id(), 1, "news", "ours"));
    peer.send(sub.node, published(peer.id(), 1, "news", "theirs"));
    ASSERT_TRUE(wait_for([&] { return !inbox.got().empty(); }));
    EXPECT_EQ(inbox.got(), Got{"theirs"});
    sub.node.stop();
}

// Neither asked for, nor kept; and a peer that takes us for a subscriber is told better.
TEST(PubSubTest, ATopicWeAreNotSubscribedToIsNotCarried) {
    PubSubNode sub(RawPeer::config());
    ASSERT_OK(sub.node.start());
    RawPeer peer(MessageType::Gossip);
    ASSERT_NO_FATAL_FAILURE(peer.connect(sub.node));
    peer.send(sub.node, topic_message("01", "news"));
    peer.send(sub.node, published(peer.id(), 1, "news", "hi"));
    peer.send(sub.node, hex("06 0001") + message_id(peer.id(), 1));
    peer.send(sub.node, topic_message("05", "news") + hex("0001") + message_id(peer.id(), 2));
    peer.send(sub.node, topic_message("03", "news"));
    EXPECT_EQ(peer.next(), topic_message("02", "news")) << "UNSUBSCRIBE";
    EXPECT_EQ(peer.next(), topic_message("04", "news")) << "PRUNE";

    // Subscribed now, it takes the message all the same.
    Inbox inbox;
    sub.ps->subscribe("news", inbox.handler());
    peer.send(sub.node, published(peer.id(), 1, "news", "hi"));
    ASSERT_TRUE(wait_for([&] { return inbox.got().size() == 1; }));
    sub.node.stop();
}

// A peer cannot have us remember whatever it likes.
TEST(PubSubTest, TheTopicsOfAPeerAreBounded) {
    PubSubNode sub(RawPeer::config());
    ASSERT_OK(sub.node.start());
    RawPeer peer(MessageType::Gossip);
    ASSERT_NO_FATAL_FAILURE(peer.connect(sub.node));
    const auto topic = [](int n) {
        return std::to_string(n) + std::string(60000, 't');
    };
    const auto known = [&](const std::string& name) {
        return !sub.ps->peers_for_topic(name).empty();
    };
    for (int n = 0; n < 100; ++n) {
        peer.send(sub.node, topic_message("01", topic(n)));
    }
    ASSERT_TRUE(wait_for([&] { return known(topic(0)); }));
    peer.send(sub.node, topic_message("01", "after"));
    peer.send(sub.node, topic_message("02", topic(0)));
    ASSERT_TRUE(wait_for([&] { return !known(topic(0)); }));
    EXPECT_TRUE(known(topic(50)));
    EXPECT_FALSE(known(topic(99)));
    // What it takes back makes room.
    peer.send(sub.node, topic_message("01", topic(99)));
    EXPECT_TRUE(wait_for([&] { return known(topic(99)); }));
    sub.node.stop();
}

// So that peers hear a question before its answer.
TEST(PubSubTest, AMessageIsSentBeforeWhatItsHandlerPublishes) {
    PubSubNode sub(RawPeer::config());
    sub.ps->subscribe("chat", [&](const PeerId&, const std::string&, ByteView data) {
        if (str(data) == "question") {
            sub.ps->publish("chat", ByteView(std::string("answer")));
        }
    });
    ASSERT_OK(sub.node.start());
    RawPeer peer(MessageType::Gossip);
    ASSERT_NO_FATAL_FAILURE(peer.connect(sub.node));
    EXPECT_EQ(peer.next(), topic_message("01", "chat"));
    peer.send(sub.node, topic_message("01", "chat"));
    EXPECT_EQ(peer.next(), topic_message("03", "chat"));
    sub.ps->publish("chat", ByteView(std::string("question")));
    const Bytes first = peer.next();
    const Bytes second = peer.next();
    EXPECT_EQ(slice(first, 47, first.size() - 47), ascii("question"));
    EXPECT_EQ(slice(second, 47, second.size() - 47), ascii("answer"));
    sub.node.stop();
}

// Without a validator of its own a topic is checked by the one for all, also once it had one.
TEST(PubSubTest, AValidatorCanBeTakenBack) {
    PubSubNode sub(RawPeer::config());
    Inbox inbox;
    sub.ps->subscribe("news", inbox.handler());
    const auto only = [](std::string wanted) {
        return [wanted](const PeerId&, const std::string&, ByteView data) {
            return str(data) == wanted ? ValidationResult::Accept : ValidationResult::Ignore;
        };
    };
    sub.ps->set_validator("", only("all"));
    sub.ps->set_validator("news", only("news"));
    ASSERT_OK(sub.node.start());
    RawPeer peer(MessageType::Gossip);
    ASSERT_NO_FATAL_FAILURE(peer.connect(sub.node));
    peer.send(sub.node, published(peer.id(), 1, "news", "all"));
    peer.send(sub.node, published(peer.id(), 2, "news", "news"));
    ASSERT_TRUE(wait_for([&] { return inbox.got() == Got{"news"}; }));
    sub.ps->set_validator("news", nullptr);
    peer.send(sub.node, published(peer.id(), 3, "news", "news"));
    peer.send(sub.node, published(peer.id(), 4, "news", "all"));
    ASSERT_TRUE(wait_for([&] { return inbox.got().size() == 2; }));
    EXPECT_EQ(inbox.got(), (Got{"news", "all"}));
    sub.node.stop();
}

// Three heartbeats long peers outside the mesh are told of a message, and for five it is there.
TEST(PubSubTest, AMessageIsOfferedForAFewHeartbeats) {
    PubSub::Config config = fast_gossip();
    config.mesh_low = config.mesh_target = config.mesh_high = 0;
    PubSubNode sub(RawPeer::config(), config);
    sub.ps->subscribe("news", [](const PeerId&, const std::string&, ByteView) {});
    ASSERT_OK(sub.node.start());
    RawPeer peer(MessageType::Gossip);
    ASSERT_NO_FATAL_FAILURE(peer.connect(sub.node));
    EXPECT_EQ(peer.next(), topic_message("01", "news"));
    peer.send(sub.node, topic_message("01", "news"));
    ASSERT_TRUE(wait_for([&] { return sub.ps->peers_for_topic("news").size() == 1; }));

    peer.send(sub.node, published(peer.id(), 1, "news", "hi"));
    const Bytes id = message_id(peer.id(), 1);
    for (int beat = 0; beat < config.history_gossip; ++beat) {
        EXPECT_EQ(peer.next(), topic_message("05", "news") + hex("0001") + id) << beat;
    }
    EXPECT_EQ(peer.next(500ms), Bytes{});
    peer.send(sub.node, hex("06 0001") + id);
    EXPECT_EQ(peer.next(200ms), Bytes{}) << "it is gone by now";
    sub.node.stop();
}

// A run of large messages does not fill the memory. The newest is there in any case.
TEST(PubSubTest, TheMessagesKeptAreBounded) {
    PubSub::Config config;
    config.history_bytes = 5000;
    PubSubNode sub(RawPeer::config(), config);
    sub.ps->subscribe("news", [](const PeerId&, const std::string&, ByteView) {});
    ASSERT_OK(sub.node.start());
    RawPeer peer(MessageType::Gossip);
    ASSERT_NO_FATAL_FAILURE(peer.connect(sub.node));
    EXPECT_EQ(peer.next(), topic_message("01", "news"));
    const std::string data(1000, 'x');
    for (uint8_t n = 1; n <= 10; ++n) {
        peer.send(sub.node, published(peer.id(), n, "news", data));
    }
    const auto ask = [&](uint8_t from, uint8_t to) {
        Bytes wanted = hex("06 00") + Bytes{static_cast<uint8_t>(to - from + 1)};
        for (uint8_t n = from; n <= to; ++n) {
            wanted = wanted + message_id(peer.id(), n);
        }
        peer.send(sub.node, wanted);
    };
    ask(1, 10);
    for (uint8_t n = 7; n <= 10; ++n) {
        EXPECT_EQ(peer.next(), published(peer.id(), n, "news", data)) << int{n};
    }
    peer.send(sub.node, published(peer.id(), 11, "news", std::string(9000, 'y')));
    ask(7, 11);
    EXPECT_EQ(peer.next(), published(peer.id(), 11, "news", std::string(9000, 'y')));
    EXPECT_EQ(peer.next(200ms), Bytes{});
    sub.node.stop();
}

// What was there before it was stopped is offered to nobody, and taken by nobody here again.
TEST(PubSubTest, ARestartedNodeBeginsWithoutMessages) {
    PubSub::Config config;
    config.heartbeat_interval = 200ms;
    config.mesh_low = config.mesh_target = config.mesh_high = 0;
    PubSubNode sub(RawPeer::config(), config);
    Inbox inbox;
    sub.ps->subscribe("news", inbox.handler());
    const PeerId other = RawPeer(MessageType::Gossip).id();
    for (uint8_t run = 1; run <= 2; ++run) {
        ASSERT_OK(sub.node.start());
        RawPeer now(MessageType::Gossip);
        ASSERT_NO_FATAL_FAILURE(now.connect(sub.node));
        EXPECT_EQ(now.next(), topic_message("01", "news"));
        now.send(sub.node, topic_message("01", "news"));
        EXPECT_EQ(now.next(500ms), Bytes{}) << "run " << int{run};
        now.send(sub.node, published(other, run, "news", std::to_string(run)));
        now.send(sub.node, published(other, 1, "news", "again"));
        EXPECT_EQ(now.next(), topic_message("05", "news") + hex("0001") + message_id(other, run));
        sub.node.stop();
    }
    EXPECT_EQ(inbox.got(), (Got{"1", "2"}));
}

// A mesh grown too large is cut back, and each peer it loses is told.
TEST(PubSubTest, AMeshTooLargeIsCutBack) {
    PubSub::Config config = fast_gossip();
    config.mesh_low = 0;
    config.mesh_target = 1;
    config.mesh_high = 2;
    PubSubNode sub(RawPeer::config(), config);
    sub.ps->subscribe("news", [](const PeerId&, const std::string&, ByteView) {});
    ASSERT_OK(sub.node.start());
    std::vector<std::unique_ptr<RawPeer>> peers;
    for (int i = 0; i < 3; ++i) {
        peers.push_back(std::make_unique<RawPeer>(MessageType::Gossip));
        ASSERT_NO_FATAL_FAILURE(peers.back()->connect(sub.node));
        EXPECT_EQ(peers.back()->next(), topic_message("01", "news"));
        if (i == 2) {
            std::this_thread::sleep_for(200ms);
            EXPECT_EQ(sub.ps->mesh_peers("news").size(), 2u) << "two are not too many";
        }
        peers.back()->send(sub.node, topic_message("03", "news"));
        ASSERT_TRUE(
            wait_for([&] { return sub.ps->peers_for_topic("news").size() == peers.size(); }));
    }
    ASSERT_TRUE(wait_for([&] { return sub.ps->mesh_peers("news").size() == 1; }));
    int pruned = 0;
    for (const auto& peer : peers) {
        if (const Bytes message = peer->next(300ms); !message.empty()) {
            EXPECT_EQ(message, topic_message("04", "news"));
            EXPECT_NE(peer->id(), sub.ps->mesh_peers("news").at(0));
            ++pruned;
        }
    }
    EXPECT_EQ(pruned, 2);
    sub.node.stop();
}

// It goes neither back to where it came from nor to who published it.
TEST(PubSubTest, AMessageIsNotSentBack) {
    PubSubNode sub(RawPeer::config());
    sub.ps->subscribe("news", [](const PeerId&, const std::string&, ByteView) {});
    ASSERT_OK(sub.node.start());
    RawPeer origin(MessageType::Gossip);
    RawPeer carrier(MessageType::Gossip);
    RawPeer other(MessageType::Gossip);
    for (RawPeer* peer : {&origin, &carrier, &other}) {
        ASSERT_NO_FATAL_FAILURE(peer->connect(sub.node));
        EXPECT_EQ(peer->next(), topic_message("01", "news"));
        peer->send(sub.node, topic_message("03", "news"));
    }
    ASSERT_TRUE(wait_for([&] { return sub.ps->mesh_peers("news").size() == 3; }));
    const Bytes message = published(origin.id(), 1, "news", "hi");
    carrier.send(sub.node, message);
    EXPECT_EQ(other.next(), message);
    EXPECT_EQ(origin.next(100ms), Bytes{});
    EXPECT_EQ(carrier.next(100ms), Bytes{});
    sub.node.stop();
}

// A topic of others is published to through the same few peers, until it is left alone for long.
TEST(PubSubTest, TheFanoutIsKeptWhileItIsUsed) {
    for (const bool kept : {true, false}) {
        PubSub::Config config;
        config.heartbeat_interval = 2ms;
        config.fanout_size = 1;
        config.fanout_ttl = kept ? 60000ms : 0ms;
        PubSubNode sub(RawPeer::config(), config);
        ASSERT_OK(sub.node.start());
        RawPeer one(MessageType::Gossip);
        RawPeer two(MessageType::Gossip);
        for (RawPeer* peer : {&one, &two}) {
            ASSERT_NO_FATAL_FAILURE(peer->connect(sub.node));
            peer->send(sub.node, topic_message("01", "news"));
        }
        ASSERT_TRUE(wait_for([&] { return sub.ps->peers_for_topic("news").size() == 2; }));
        for (int i = 0; i < 40; ++i) {
            sub.ps->publish("news", ByteView(std::string("hi")));
            std::this_thread::sleep_for(20ms);
        }
        std::size_t to_one = 0;
        std::size_t to_two = 0;
        while (!one.next(50ms).empty()) {
            ++to_one;
        }
        while (!two.next(50ms).empty()) {
            ++to_two;
        }
        EXPECT_EQ(to_one + to_two, 40u);
        EXPECT_EQ((std::min)(to_one, to_two) == 0, kept) << to_one << " and " << to_two;
        sub.node.stop();
    }
}

TEST(PubSubTest, APeerThatLeavesIsNoSubscriber) {
    PubSubNode sub(RawPeer::config());
    sub.ps->subscribe("ours", [](const PeerId&, const std::string&, ByteView) {});
    ASSERT_OK(sub.node.start());
    {
        RawPeer peer(MessageType::Gossip);
        ASSERT_NO_FATAL_FAILURE(peer.connect(sub.node));
        peer.send(sub.node, topic_message("01", "ours"));
        peer.send(sub.node, topic_message("01", "theirs"));
        ASSERT_TRUE(wait_for([&] { return sub.ps->peers_for_topic("theirs").size() == 1; }));
        EXPECT_EQ(sub.ps->mesh_peers("ours").size(), 1u);
    }
    EXPECT_TRUE(wait_for([&] { return sub.ps->peers_for_topic("theirs").empty(); }));
    EXPECT_TRUE(sub.ps->peers_for_topic("ours").empty());
    EXPECT_TRUE(sub.ps->mesh_peers("ours").empty());
    sub.node.stop();
}

TEST(PubSubTest, ASecondSubscriptionReplacesTheHandler) {
    PubSubNode sub(RawPeer::config());
    Inbox first;
    Inbox second;
    sub.ps->subscribe("news", first.handler());
    ASSERT_OK(sub.node.start());
    sub.ps->publish("news", ByteView(std::string("1")));
    sub.ps->subscribe("news", second.handler());
    sub.ps->publish("news", ByteView(std::string("2")));
    EXPECT_EQ(first.got(), Got{"1"});
    EXPECT_EQ(second.got(), Got{"2"});
    sub.ps->unsubscribe("news");
    sub.ps->publish("news", ByteView(std::string("3")));
    EXPECT_EQ(second.got(), Got{"2"});
    sub.node.stop();
}
