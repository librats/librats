#include <librats/node/node.h>
#include <librats/subsystems/dht_discovery.h>
#include <iostream>
#include <memory>
#include <thread>
#include <chrono>

using namespace librats;

int main() {
    NodeConfig config;
    config.listen_port = 8080;
    // The protocol is bound into the handshake: only peers with the exact same
    // (name/version) can complete a connection.
    config.protocol = "my_app/1.0";

    Node node(config);

    // DHT discovery announces + searches under a discovery key and dials any
    // peers it finds. An empty key defaults to config.protocol, so peers of the
    // same app/version discover each other automatically.
    node.add_subsystem(std::make_unique<DhtDiscovery>(DhtDiscovery::Config{}));

    node.on_peer_connected([](const Peer& peer) {
        std::cout << "Discovered peer: " << peer.id().short_hex() << std::endl;
    });

    std::cout << "Protocol: " << node.protocol() << std::endl;

    // start() brings up the DHT; announcing + searching runs as a task on the
    // node's control loop.
    if (Status started = node.start(); !started) return 1;

    std::this_thread::sleep_for(std::chrono::minutes(5));  // let discovery run
    node.stop();
    return 0;
}
