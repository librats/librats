#include <librats/node/node.h>
#include <librats/subsystems/pubsub.h>
#include <librats/subsystems/dht_discovery.h>
#include <iostream>
#include <memory>

using namespace librats;

int main() {
    Node node(NodeConfig{/*listen_port=*/8080});
    auto* pubsub = node.add_subsystem(std::make_unique<PubSub>());
    node.add_subsystem(std::make_unique<DhtDiscovery>(DhtDiscovery::Config{}));  // find peers to gossip with

    // Optional: validate inbound messages before they are delivered or forwarded.
    pubsub->set_validator("chat", [](const PeerId& from, const std::string& topic, ByteView data) {
        // Only accept messages shorter than 1000 bytes.
        return data.size() <= 1000 ? ValidationResult::Accept : ValidationResult::Reject;
    });

    // Subscribe: installs the delivery handler and joins the topic mesh.
    pubsub->subscribe("chat", [](const PeerId& from, const std::string& topic, ByteView data) {
        std::cout << "Chat from " << from.short_hex() << ": "
                  << std::string(reinterpret_cast<const char*>(data.data()), data.size()) << std::endl;
    });

    if (Status started = node.start(); !started) return 1;

    // Publish along the mesh — relayed to every subscriber, even several hops away.
    std::string line;
    while (std::getline(std::cin, line))
        pubsub->publish("chat", ByteView(line));

    node.stop();
    return 0;
}
