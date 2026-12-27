#include <librats/node/node.h>
#include <chrono>
#include <iostream>
#include <string>
#include <thread>

using namespace librats;
using namespace std::chrono_literals;

int main() {
    Node node(NodeConfig{/*listen_port=*/8080});

    // A live message arrives in time or not at all: whole, never in part.
    node.on("video", [](const Peer& peer, ByteView frame) {
        std::cout << frame.size() << " bytes from " << peer.id().short_hex() << "\n";
    });

    if (Status started = node.start(); !started) return 1;
    node.connect("127.0.0.1", 8081);

    const std::string frame(24 * 1024, 'x');   // your encoder's output goes here
    for (int i = 0; i < 300; ++i) {
        // Worth delivering within 150 ms. Repaired while that can still work,
        // dropped once it cannot, so old frames never hold up new ones.
        node.broadcast("video", ByteView(frame), {150ms});
        std::this_thread::sleep_for(33ms);
    }
    node.stop();
}
