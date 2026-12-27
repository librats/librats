#include <librats/node/node.h>
#include <librats/subsystems/message_json.h>
#include <degitx/json/value.hpp>
#include <iostream>
#include <memory>
#include <string>

using namespace librats;
namespace json = degitx::json;

int main() {
    Node node(NodeConfig{/*listen_port=*/8080});
    node.add_subsystem(std::make_unique<MessageJson>());  // reached via node.json()

    // Typed JSON handlers. The sender is the AUTHENTICATED PeerId from the
    // handshake — it cannot be spoofed by a field in the payload.
    node.json()->on("chat", [](const PeerId& from, const json::Value& data) {
        std::cout << "[CHAT] " << from.short_hex() << ": "
                  << data.value("message", "") << std::endl;
    });

    node.json()->on("user_join", [](const PeerId& from, const json::Value& data) {
        std::cout << "[JOIN] " << data.value("username", "") << " joined" << std::endl;
    });

    // Announce ourselves whenever a peer connects.
    node.on_peer_connected([&](const Peer& peer) {
        std::cout << "Peer connected: " << peer.id().short_hex() << std::endl;
        node.json()->send(peer.id(), "user_join",
            json::Value{{"username", "User_" + node.local_id().short_hex()}});
    });

    if (Status started = node.start(); !started) return 1;
    node.connect("127.0.0.1", 8081);   // or let a discovery subsystem find peers

    // Every line typed becomes a chat message to all connected peers.
    std::string line;
    while (std::getline(std::cin, line))
        node.json()->broadcast("chat", json::Value{{"message", line}});

    node.stop();
    return 0;
}
