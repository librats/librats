/**
 * Smoke test for a packaged static library: compiles against the installed C++
 * headers (and libdegitx's, installed beside them) and links against the installed
 * archives. A shared library is tested by test_package_c_api.cpp instead.
 *
 * It touches one out-of-line member of each public type rather than just
 * constructing a Node, so a header that reaches code the package does not ship
 * (or a libdegitx component missing from the link) fails here, not downstream.
 *
 * Nothing here opens a socket: subsystems are attached but the node is never
 * started, which is enough to force the linker to resolve their symbols.
 */

#include <librats/node/node.h>
#include <librats/subsystems/dht_discovery.h>
#include <librats/subsystems/file_transfer.h>
#include <librats/subsystems/mdns_discovery.h>
#include <librats/subsystems/message_json.h>
#include <librats/subsystems/peer_exchange.h>
#include <librats/subsystems/ping_service.h>
#include <librats/subsystems/port_mapping_service.h>
#include <librats/subsystems/pubsub.h>
#include <librats/subsystems/reconnection.h>

#include <cstdio>
#include <memory>

int main() {
    librats::NodeConfig config;
    config.listen_port = 0;  // ephemeral
    librats::Node node(config);

    // Every opt-in subsystem, so a missing export on any of them breaks the build.
    node.add_subsystem(std::make_unique<librats::DhtDiscovery>(librats::DhtDiscovery::Config{}));
    node.add_subsystem(std::make_unique<librats::MdnsDiscovery>());
    node.add_subsystem(std::make_unique<librats::PubSub>());
    node.add_subsystem(std::make_unique<librats::FileTransfer>("."));
    node.add_subsystem(std::make_unique<librats::MessageJson>());
    node.add_subsystem(std::make_unique<librats::PingService>());
    node.add_subsystem(std::make_unique<librats::PeerExchange>());
    node.add_subsystem(std::make_unique<librats::PortMappingService>());
    node.add_subsystem(std::make_unique<librats::ReconnectionService>());

    // Value types that cross the boundary by value.
    const auto address = librats::Address::parse("127.0.0.1:4242");
    if (!address) {
        std::fputs("librats: Address::parse failed\n", stderr);
        return 1;
    }

    std::printf("librats peer id: %s  peers: %zu  addr: %s\n",
                node.local_id().short_hex().c_str(),
                node.peer_count(),
                address->to_string().c_str());
    return 0;
}
