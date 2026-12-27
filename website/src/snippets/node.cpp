#include <librats/node/node.h>
#include <iostream>
#include <string>

using namespace librats;

int main() {
    // A bare Node: encrypted transport plus messages on named channels.
    Node node(NodeConfig{/*listen_port=*/8080});

    // Handlers run on a reactor thread. Register them before start().
    node.on_peer_connected([](const Peer& peer) {
        std::cout << "connected: " << peer.id().short_hex() << "\n";
    });
    node.on("chat", [](const Peer& peer, ByteView data) {
        std::cout << peer.id().short_hex() << ": "
                  << std::string(reinterpret_cast<const char*>(data.data()), data.size()) << "\n";
    });

    if (Status started = node.start(); !started) {
        std::cerr << started.error().message() << "\n";
        return 1;
    }

    // Dial a peer by address, or attach a discovery subsystem to find one.
    node.connect("127.0.0.1", 8081);

    // Every line typed goes to all connected peers.
    std::string line;
    while (std::getline(std::cin, line)) node.broadcast("chat", ByteView(line));

    node.stop();
}
