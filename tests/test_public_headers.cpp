// What a program gets by including the public headers, and what it does not: the
// transport behind a Node is nobody's business but the node's, and the sockets behind
// the transport bring the system's headers (and, on Windows, its macros) with them.

#include "librats/node/node.h"
#include "librats/subsystems/file_transfer.h"
#include "librats/subsystems/hole_punch.h"
#include "librats/subsystems/mdns_discovery.h"
#include "librats/subsystems/message_json.h"
#include "librats/subsystems/peer_exchange.h"
#include "librats/subsystems/ping_service.h"
#include "librats/subsystems/port_mapping_service.h"
#include "librats/subsystems/pubsub.h"
#include "librats/subsystems/reconnection.h"
#include "librats/subsystems/relay.h"
#include "librats/subsystems/rendezvous.h"

// Before any other header, gtest's included, can bring them.
#if defined(_WINDOWS_) || defined(_WINSOCK2API_) || defined(_WINSOCKAPI_)
#error "a public header includes the Windows API"
#endif

#include <gtest/gtest.h>

#include <memory>
#include <type_traits>

// The names of what must stay hidden. librats' own class of the same name, wherever it
// is declared, is found first in namespace librats, and the check below fails.
namespace hidden {
struct Connection {};
struct Dialer {};
struct Link {};
struct MessageRouter {};
struct PeerTable {};
struct Reactor {};
struct ReactorPool {};
struct RelayLink {};
struct Transport {};
struct UdpMux {};
} // namespace hidden

namespace librats {
using namespace hidden;

static_assert(std::is_same_v<Connection, hidden::Connection>);
static_assert(std::is_same_v<Dialer, hidden::Dialer>);
static_assert(std::is_same_v<Link, hidden::Link>);
static_assert(std::is_same_v<MessageRouter, hidden::MessageRouter>);
static_assert(std::is_same_v<PeerTable, hidden::PeerTable>);
static_assert(std::is_same_v<Reactor, hidden::Reactor>);
static_assert(std::is_same_v<ReactorPool, hidden::ReactorPool>);
static_assert(std::is_same_v<RelayLink, hidden::RelayLink>);
static_assert(std::is_same_v<Transport, hidden::Transport>);
static_assert(std::is_same_v<UdpMux, hidden::UdpMux>);

// node.h alone is enough to write and attach a subsystem.
namespace {
class Counter final : public Subsystem {
public:
    void attach(NodeContext& ctx) override {
        ctx.network.on_peer_connected([this](const Peer& /*peer*/) { ++peers; });
    }
    Status start() override { return {}; }
    void stop() override {}
    int peers = 0;
};
} // namespace

TEST(PublicHeadersTest, NodeHeaderIsEnoughForASubsystem) {
    Node node(NodeConfig{});
    const Counter* counter = node.add_subsystem(std::make_unique<Counter>());
    EXPECT_EQ(node.subsystem<Counter>(), counter);
    EXPECT_EQ(node.subsystem<PubSub>(), nullptr);
    EXPECT_EQ(node.json(), nullptr);
}

} // namespace librats
