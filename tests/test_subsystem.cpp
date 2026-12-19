#include <gtest/gtest.h>
#include "test_status.h"
#include "test_paths.h"

#include "librats/node/node.h"
#include "librats/subsystems/ping_service.h"

#include <chrono>
#include <memory>
#include <thread>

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

} // namespace

// The PingService — a subsystem built only on PeerNetwork — measures RTT in both
// directions over an encrypted link, proving the plugin contract end to end.
TEST(SubsystemTest, PingServiceMeasuresRtt) {
    Node server(listening_config());
    Node client(dialing_config());

    auto server_ping = std::make_unique<PingService>(50ms);
    auto client_ping = std::make_unique<PingService>(50ms);
    PingService* server_ping_raw = server_ping.get();
    PingService* client_ping_raw = client_ping.get();
    server.add_subsystem(std::move(server_ping));
    client.add_subsystem(std::move(client_ping));

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));

    // Each side should receive a pong from the other and record an RTT.
    ASSERT_TRUE(wait_for([&] {
        return client_ping_raw->last_rtt(server.local_id()).has_value() &&
               server_ping_raw->last_rtt(client.local_id()).has_value();
    })) << "RTT not measured in both directions";

    EXPECT_GE(server_ping_raw->alive_peer_count(), 1u);
    EXPECT_GE(client_ping_raw->alive_peer_count(), 1u);

    // A peer that has gone is not alive.
    client.stop();
    EXPECT_EQ(client_ping_raw->alive_peer_count(), 0u);
    EXPECT_TRUE(wait_for([&] { return server_ping_raw->alive_peer_count() == 0; }));
    EXPECT_FALSE(server_ping_raw->last_rtt(client.local_id()).has_value());
    server.stop();
}

// A subsystem with no peers just idles quietly; start/stop must be clean.
TEST(SubsystemTest, PingServiceIdleStartStop) {
    Node node(dialing_config());
    node.add_subsystem(std::make_unique<PingService>(20ms));
    ASSERT_OK(node.start());
    std::this_thread::sleep_for(80ms);  // let the ping loop spin a few times
    node.stop();
    SUCCEED();
}

namespace {

// Uses the node at every point of its life it can, its own destruction included.
class LastWord final : public Subsystem {
public:
    LastWord(size_t& said, PeerId& id) : said_(&said), id_(&id) {}
    ~LastWord() override { speak(); }

    void attach(NodeContext& ctx) override { network_ = &ctx.network; }
    Status start() override { return {}; }
    void stop() override { speak(); }

private:
    void speak() {
        if (network_ == nullptr) return;
        static_cast<void>(network_->broadcast(MessageType::App, {}));  // nobody is there to hear
        *id_ = network_->local_id();
        ++*said_;
    }

    PeerNetwork* network_ = nullptr;
    size_t*      said_;
    PeerId*      id_;
};

} // namespace

// The node a subsystem was given works for as long as the subsystem lives, also while
// the node itself is being destroyed.
TEST(SubsystemTest, TheNetworkOutlivesTheSubsystem) {
    size_t said = 0;
    PeerId spoke_as;
    PeerId id;
    {
        Node node(listening_config());
        id = node.local_id();
        node.add_subsystem(std::make_unique<LastWord>(said, spoke_as));
        ASSERT_OK(node.start());
    }  // not stopped first: the destructor does it
    EXPECT_EQ(said, 2u);
    EXPECT_EQ(spoke_as, id);
}
