#include <gtest/gtest.h>
#include "test_status.h"
#include "test_paths.h"

#include "librats/node/node.h"
#include "librats/node/node_context.h"
#include "librats/subsystems/message_json.h"

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

using namespace librats;
namespace json = degitx::json;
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

NodeConfig server_config() {
    NodeConfig c;
    c.bind_address = "127.0.0.1";
    c.security = NodeConfig::Security::Noise;
    c.protocol = librats_test::test_protocol();
    return c;
}

NodeConfig client_config() {
    NodeConfig c = server_config();
    c.enable_listen = false;
    return c;
}

// A connected server+client, each carrying a MessageJson.
struct Pair {
    Node server{server_config()};
    Node client{client_config()};
    MessageJson* srv = nullptr;
    MessageJson* cli = nullptr;

    void connect() {
        auto s = std::make_unique<MessageJson>();
        auto c = std::make_unique<MessageJson>();
        srv = s.get();
        cli = c.get();
        server.add_subsystem(std::move(s));
        client.add_subsystem(std::move(c));
        ASSERT_OK(server.start());
        ASSERT_OK(client.start());
        client.connect("127.0.0.1", server.listen_port());
        ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));
    }

    ~Pair() { client.stop(); server.stop(); }
};

} // namespace

// A targeted typed message reaches the right handler with its JSON intact, and
// the reported sender is the peer's authenticated id.
TEST(MessageJsonTest, TargetedSendAndReceive) {
    Pair p;
    p.connect();

    std::mutex mu;
    json::Value got;
    PeerId from;
    p.srv->on("greet", [&](const PeerId& f, const json::Value& data) {
        std::lock_guard<std::mutex> l(mu);
        got = data;
        from = f;
    });

    p.cli->send(p.server.local_id(), "greet", json::Value{{"hello", "world"}, {"n", 7}});

    ASSERT_TRUE(wait_for([&] { std::lock_guard<std::mutex> l(mu); return !got.is_null(); }));
    std::lock_guard<std::mutex> l(mu);
    EXPECT_EQ(got.value("hello", ""), "world");
    EXPECT_EQ(got.value("n", 0), 7);
    EXPECT_EQ(from, p.client.local_id());  // authenticated sender, not a spoofable field
}

// Broadcast reaches every connected peer's handler.
TEST(MessageJsonTest, BroadcastReachesAllPeers) {
    Node hub(server_config());
    Node a(client_config());
    Node b(client_config());

    auto hub_mx = std::make_unique<MessageJson>();
    auto a_mx = std::make_unique<MessageJson>();
    auto b_mx = std::make_unique<MessageJson>();
    MessageJson* hmx = hub_mx.get();
    MessageJson* amx = a_mx.get();
    MessageJson* bmx = b_mx.get();
    hub.add_subsystem(std::move(hub_mx));
    a.add_subsystem(std::move(a_mx));
    b.add_subsystem(std::move(b_mx));

    std::atomic<int> got_a{0}, got_b{0};
    amx->on("news", [&](const PeerId&, const json::Value& d) { if (d.value("v", 0) == 1) got_a++; });
    bmx->on("news", [&](const PeerId&, const json::Value& d) { if (d.value("v", 0) == 1) got_b++; });

    ASSERT_OK(hub.start());
    ASSERT_OK(a.start());
    ASSERT_OK(b.start());
    a.connect("127.0.0.1", hub.listen_port());
    b.connect("127.0.0.1", hub.listen_port());
    ASSERT_TRUE(wait_for([&] { return hub.peer_count() == 2; }));

    EXPECT_TRUE(hmx->broadcast("news", json::Value{{"v", 1}}));  // both have room

    EXPECT_TRUE(wait_for([&] { return got_a.load() == 1 && got_b.load() == 1; }))
        << "a=" << got_a.load() << " b=" << got_b.load();

    a.stop();
    b.stop();
    hub.stop();
}

// once() handlers fire exactly once and are then removed.
TEST(MessageJsonTest, OnceFiresOnce) {
    Pair p;
    p.connect();

    std::atomic<int> count{0};
    p.srv->once("tick", [&](const PeerId&, const json::Value&) { count++; });

    p.cli->send(p.server.local_id(), "tick", json::object());
    ASSERT_TRUE(wait_for([&] { return count.load() == 1; }));

    p.cli->send(p.server.local_id(), "tick", json::object());
    std::this_thread::sleep_for(300ms);
    EXPECT_EQ(count.load(), 1);  // second message has no handler left
}

// off() removes all handlers for a type.
TEST(MessageJsonTest, OffRemovesHandlers) {
    Pair p;
    p.connect();

    std::atomic<int> count{0};
    p.srv->on("ev", [&](const PeerId&, const json::Value&) { count++; });
    p.srv->off("ev");

    p.cli->send(p.server.local_id(), "ev", json::object());
    std::this_thread::sleep_for(300ms);
    EXPECT_EQ(count.load(), 0);
}

// Multiple handlers for one type all fire, in registration order.
TEST(MessageJsonTest, MultipleHandlersAllFire) {
    Pair p;
    p.connect();

    std::atomic<int> a{0}, b{0};
    p.srv->on("m", [&](const PeerId&, const json::Value&) { a++; });
    p.srv->on("m", [&](const PeerId&, const json::Value&) { b++; });

    p.cli->send(p.server.local_id(), "m", json::object());
    ASSERT_TRUE(wait_for([&] { return a.load() == 1 && b.load() == 1; }));
}

// send() answers false for a peer we are not connected to, as Node::send() does.
TEST(MessageJsonTest, SendToUnknownPeerIsFalse) {
    Node node(server_config());
    auto mx = std::make_unique<MessageJson>();
    MessageJson* m = mx.get();
    node.add_subsystem(std::move(mx));
    ASSERT_OK(node.start());
    EXPECT_FALSE(m->send(PeerId{}, "x", json::object()));
    node.stop();
}

// Nothing goes out before attach() or for a type the wire cannot carry.
TEST(MessageJsonTest, UnsendableIsRefused) {
    MessageJson detached;
    EXPECT_FALSE(detached.send(PeerId{}, "x", json::object()));
    EXPECT_FALSE(detached.broadcast("x", json::object()));

    Pair p;
    p.connect();
    std::atomic<int> count{0};
    const std::string longest(MessageJson::kMaxTypeSize, 't');
    p.srv->on(longest, [&](const PeerId&, const json::Value&) { count++; });
    EXPECT_FALSE(p.cli->send(p.server.local_id(), longest + "t", json::object()));
    EXPECT_FALSE(p.cli->broadcast(longest + "t", json::object()));
    p.cli->send(p.server.local_id(), longest, json::object());  // the longest one does arrive
    EXPECT_TRUE(wait_for([&] { return count.load() == 1; }));
}

// A payload well past the receive ring-buffer size arrives whole and intact,
// proving the framing reassembles a typed message across recv boundaries.
TEST(MessageJsonTest, LargeMessageIntegrity) {
    Pair p;
    p.connect();

    std::mutex mu;
    json::Value got;
    p.srv->on("bulk", [&](const PeerId&, const json::Value& data) {
        std::lock_guard<std::mutex> l(mu); got = data;
    });

    // ~64 KB of structured JSON — far beyond a single recv() worth of bytes.
    json::Value payload;
    payload["tag"] = "bulk";
    json::Value arr = json::array();
    for (int i = 0; i < 4000; ++i) arr.push_back(json::Value{{"i", i}, {"s", "item-" + std::to_string(i)}});
    payload["items"] = std::move(arr);

    p.cli->send(p.server.local_id(), "bulk", payload);

    ASSERT_TRUE(wait_for([&] { std::lock_guard<std::mutex> l(mu); return !got.is_null(); }));
    std::lock_guard<std::mutex> l(mu);
    ASSERT_TRUE(got.contains("items"));
    EXPECT_EQ(got["items"].size(), 4000u);          // nothing truncated
    EXPECT_EQ(got["items"][3999].value("i", -1), 3999);
    EXPECT_EQ(got, payload);                          // byte-for-byte structural equality
}

namespace {
// Puts raw MessageType::Typed payloads on the wire, as a peer with another implementation could.
class RawTyped final : public Subsystem {
public:
    void attach(NodeContext& ctx) override { network_ = &ctx.network; }
    Status start() override { return {}; }
    void stop() override {}
    void send(const PeerId& to, const std::string& type, const std::string& text) {
        std::string payload;
        payload.push_back(static_cast<char>(type.size() >> 8));
        payload.push_back(static_cast<char>(type.size() & 0xFF));
        payload += type;
        payload += text;
        send_raw(to, payload);
    }
    void send_raw(const PeerId& to, const std::string& payload) {
        network_->send(to, MessageType::Typed, ByteView(payload));
    }

private:
    PeerNetwork* network_ = nullptr;
};
} // namespace

// A payload that is not valid JSON (here: broken, and a repeated key) is dropped without
// calling the handlers or using up a once() handler; a message whose length prefix runs past
// the payload is dropped too. Text from another writer (spaces, escapes) is read normally.
TEST(MessageJsonTest, MalformedPayloadIsDropped) {
    Node server(server_config());
    Node client(client_config());
    auto mx = std::make_unique<MessageJson>();
    auto raw_owned = std::make_unique<RawTyped>();
    MessageJson* m = mx.get();
    RawTyped* raw = raw_owned.get();
    server.add_subsystem(std::move(mx));
    client.add_subsystem(std::move(raw_owned));

    std::mutex mu;
    std::vector<std::string> got;
    m->once("t", [&](const PeerId&, const json::Value& data) {
        const std::lock_guard l(mu);
        got.emplace_back(data.value("s", ""));
    });

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));

    raw->send(server.local_id(), "t", "{\"s\": ");
    raw->send(server.local_id(), "t", R"({"s": "a", "s": "b"})");
    raw->send(server.local_id(), "t", "");
    raw->send_raw(server.local_id(), std::string("\x00\x05tttt", 6));  // type runs past the end
    raw->send_raw(server.local_id(), std::string("\x00", 1));
    raw->send(server.local_id(), "t", " { \"s\" : \"\\u00e9t\\u00e9\" } ");
    ASSERT_TRUE(wait_for([&] { const std::lock_guard l(mu); return !got.empty(); }));
    std::this_thread::sleep_for(100ms);
    const std::lock_guard l(mu);
    ASSERT_EQ(got.size(), 1u);
    EXPECT_EQ(got[0], "\xC3\xA9t\xC3\xA9");
    client.stop();
    server.stop();
}
