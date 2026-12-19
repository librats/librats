#include <gtest/gtest.h>
#include "test_status.h"
#include "test_paths.h"

#include "librats/node/node.h"
#include "librats/subsystems/ping_service.h"
#include "librats/subsystems/port_mapping_service.h"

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

// The PortMappingService brings up its UPnP + NAT-PMP backends against the node's
// listen port. With no router answering (the usual CI case) the backends simply
// report failure; the contract under test is that attach/start/stop is clean and
// joins the backend worker threads without hanging — and that no public address
// is recorded when no usable mapping was established.
TEST(SubsystemTest, PortMappingIdleStartStop) {
    Node node(listening_config());
    auto mapper = std::make_unique<PortMappingService>();
    PortMappingService* raw = mapper.get();
    node.add_subsystem(std::move(mapper));

    ASSERT_OK(node.start());
    ASSERT_NE(node.listen_port(), 0);
    std::this_thread::sleep_for(150ms);  // let the backends attempt discovery

    // Environment-independent: a router may or may not answer on the test host.
    // If a public mapping WAS recorded, it must be internally consistent; if not,
    // nullopt is fine. Either way both queries must be safe to call.
    for (PortMapProtocol proto : {PortMapProtocol::TCP, PortMapProtocol::UDP}) {
        if (auto pub = raw->mapped_public_address(proto)) {
            EXPECT_FALSE(pub->first.empty());
            EXPECT_NE(pub->second, 0);
        }
    }
    node.stop();

    // stop() removed whatever mappings existed, so no public address may survive it
    // — otherwise a NetworkChanged restart would keep handing out the old LAN's.
    EXPECT_FALSE(raw->mapped_public_address(PortMapProtocol::TCP).has_value());
    EXPECT_FALSE(raw->mapped_public_address(PortMapProtocol::UDP).has_value());
}

// The service maps the listen port under every protocol the node actually serves,
// and nothing else: with the datagram transport off, no UDP mapping is ever asked
// for, so no UDP public address can be recorded however the local router behaves.
TEST(SubsystemTest, PortMappingSkipsDisabledTransport) {
    NodeConfig cfg = listening_config();
    cfg.enable_udp = false;
    Node node(cfg);
    auto mapper = std::make_unique<PortMappingService>();
    PortMappingService* raw = mapper.get();
    node.add_subsystem(std::move(mapper));

    ASSERT_OK(node.start());
    EXPECT_EQ(node.transports(), PeerTransportTcp);
    std::this_thread::sleep_for(150ms);

    EXPECT_FALSE(raw->mapped_public_address(PortMapProtocol::UDP).has_value());
    node.stop();
}

// Disabling both backends must make start() a no-op (no threads, no mapping).
TEST(SubsystemTest, PortMappingDisabledIsNoOp) {
    PortMappingConfig cfg;
    cfg.enabled = false;
    Node node(listening_config());
    node.add_subsystem(std::make_unique<PortMappingService>(cfg));
    ASSERT_OK(node.start());
    std::this_thread::sleep_for(20ms);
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
