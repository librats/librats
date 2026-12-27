#include <librats/node/node.h>
#include <librats/subsystems/dht_discovery.h>
#include <librats/subsystems/peer_exchange.h>
#include <librats/subsystems/port_mapping_service.h>
#include <librats/subsystems/hole_punch.h>
#include <librats/subsystems/relay.h>
#include <iostream>
#include <memory>
#include <thread>
#include <chrono>

using namespace librats;

int main() {
    NodeConfig config;
    config.listen_port = 8080;
    config.protocol    = "my_app/1.0";
    Node node(config);

    // Find peers: wide-area over the DHT, then grow the mesh by peer exchange.
    node.add_subsystem(std::make_unique<DhtDiscovery>(DhtDiscovery::Config{}));
    node.add_subsystem(std::make_unique<PeerExchange>());

    // Rung 1: ask the router to forward the port (UPnP IGD + NAT-PMP, in parallel).
    node.add_subsystem(std::make_unique<PortMappingService>());

    // Rung 2: UDP hole punching. A peer that PEX learned but could not dial is
    // punched automatically; the rendezvous goes through a peer both sides share.
    node.add_subsystem(std::make_unique<HolePunch>());

    // Rung 3: relay. Carries the connection through a common peer when a punch
    // cannot work (e.g. symmetric NAT). Still Noise-encrypted end to end; the
    // relay only moves ciphertext. Serving *other* peers' circuits is opt-in.
    Relay::Config relay;
    relay.serve = false;
    node.add_subsystem(std::make_unique<Relay>(relay));

    if (Status started = node.start(); !started) return 1;

    // Peers arrive through on_peer_connected() whichever rung got them there;
    // PeerInfo::transport says whether a link is direct or relayed.
    std::this_thread::sleep_for(std::chrono::seconds(30));

    // What the mesh has learned about our own side of the NAT:
    // Open, EndpointIndependent (punchable), EndpointDependent (needs a relay), Unknown.
    if (node.nat_status().udp_mapping() == NatMapping::EndpointDependent)
        std::cout << "symmetric NAT: direct links to other NATed peers will go via relay\n";

    node.stop();
    return 0;
}
