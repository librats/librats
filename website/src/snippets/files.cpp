#include <librats/node/node.h>
#include <librats/subsystems/file_transfer.h>
#include <iostream>
#include <memory>

using namespace librats;

int main() {
    Node node(NodeConfig{/*listen_port=*/8080});

    // Stage in-progress downloads in ./downloads; chunk size, window and
    // integrity verification are set through FileTransfer::Config if needed.
    auto* files = node.add_subsystem(std::make_unique<FileTransfer>("./downloads"));

    files->on_progress([](const FileTransfer::Progress& p) {
        std::cout << "Transfer " << p.id
                  << ": " << (int)p.percent() << "% complete"
                  << " (" << (p.transfer_rate_bps / 1024) << " KB/s)" << std::endl;
    });

    files->on_complete([](const PeerId& peer, uint64_t id, bool success, const std::string& path) {
        if (success) {
            std::cout << "Transfer completed: " << path << std::endl;
        } else {
            std::cout << "Transfer failed: " << path << std::endl;
        }
    });

    // Auto-accept incoming offers into ./downloads. A whole-file
    // SHA-256 is verified before each file is moved into place.
    files->on_offer([&](const FileTransfer::Offer& offer) {
        std::cout << "Incoming: " << offer.name
                  << " from " << offer.from.short_hex() << std::endl;
        if (Status accepted = files->accept(offer.from, offer.id, "./downloads/" + offer.name); !accepted)
            std::cerr << accepted.error().message() << std::endl;
    });

    if (Status started = node.start(); !started) return 1;
    node.connect("127.0.0.1", 8081);

    // Once a peer is connected, push a file or a whole directory to it.
    std::cout << "type a path to send it to every peer\n";
    std::string path;
    while (std::getline(std::cin, path))
        for (const auto& p : node.peers())
            if (Result<uint64_t> id = files->send_file(p.id, path); !id)   // or send_directory()
                std::cerr << id.error().message() << std::endl;

    node.stop();
    return 0;
}
