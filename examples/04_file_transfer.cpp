// 04_file_transfer — stream a file to a peer with integrity + progress.
//
// The FileTransfer subsystem implements a push model: the sender offers a file,
// the receiver accepts (choosing a destination), the sender streams it, and the
// receiver checks the whole file's SHA-256 before moving it into place (each
// chunk is already authenticated by the encrypted session).
//
// Receiver (auto-accepts any offer into ./received):
//   file_transfer <listen_port>
//
// Sender (dials the receiver, then sends the file once connected):
//   file_transfer <listen_port> <host> <port> <path-to-file>
//
//   ./file_transfer 9000
//   ./file_transfer 9001 127.0.0.1 9000 ./some-file.bin
// Both sides print progress. The sender exits once the transfer has ended: with 0
// if the receiver has the file, with 1 if anything went wrong on the way.

#include <librats/node/node.h>
#include <librats/subsystems/file_transfer.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>

using namespace librats;
using namespace std::chrono_literals;

// What became of the sender's one transfer.
enum class Outcome { Pending, Sent, Failed };

int main(int argc, char** argv) {
    if (argc != 2 && argc != 5) {
        std::cerr << "usage:\n"
                  << "  receiver: " << argv[0] << " <listen_port>\n"
                  << "  sender:   " << argv[0] << " <listen_port> <host> <port> <file>\n";
        return 1;
    }
    const bool is_sender = (argc == 5);

    NodeConfig config;
    config.listen_port  = static_cast<uint16_t>(std::stoi(argv[1]));
    config.bind_address = "::";

    Node node(config);

    // The receiver stages in-progress downloads in ./received; the sender only
    // needs a temp dir for its own bookkeeping.
    const std::string dest_dir = "./received";
    std::filesystem::create_directories(dest_dir);
    auto* files = node.add_subsystem(std::make_unique<FileTransfer>(dest_dir));

    // Set by the callbacks below, waited for at the end of main().
    std::atomic<Outcome> outcome{Outcome::Pending};
    std::atomic<bool>    connected{false};

    // Receiver side: auto-accept every offer into ./received/<name>.
    files->on_offer([&](const FileTransfer::Offer& offer) {
        std::cout << "[offer] " << offer.name << " (" << offer.size << " bytes) from "
                  << offer.from.short_hex() << " — accepting\n";
        if (Status accepted = files->accept(offer.from, offer.id, dest_dir + "/" + offer.name); !accepted)
            std::cout << "[offer] not accepted: " << accepted.error().message() << "\n";
    });
    files->on_progress([](const FileTransfer::Progress& p) {
        std::cout << "\r[progress] " << static_cast<int>(p.percent()) << "%   " << std::flush;
    });
    files->on_complete([&](const librats::PeerId& from, uint64_t id, bool ok, const std::string& path) {
        std::cout << "\n[done] transfer " << id << " with " << from.short_hex() << (ok ? " OK: " : " FAILED: ") << path << "\n";
        outcome = ok ? Outcome::Sent : Outcome::Failed;  // lets the sender exit
    });

    // Send the file as soon as the peer's handshake completes.
    const std::string send_path = is_sender ? argv[4] : std::string();
    node.on_peer_connected([&](const Peer& peer) {
        std::cout << "[+] connected: " << peer.id().short_hex() << "\n";
        connected = true;
        if (is_sender) {
            const Result<uint64_t> id = files->send_file(peer.id(), send_path);
            if (id) {
                std::cout << "sending, transfer id " << *id << "\n";
            } else {
                // Nothing was offered, so no on_complete will follow.
                std::cout << "send failed: " << id.error().message() << "\n";
                outcome = Outcome::Failed;
            }
        }
    });
    node.on_dial_failed([&](const Address& address) {
        std::cout << "could not reach " << address.to_string() << "\n";
        outcome = Outcome::Failed;
    });

    if (Status started = node.start(); !started) {
        std::cerr << "failed to start node: " << started.error().message() << "\n";
        return 1;
    }
    std::cout << "node " << node.local_id().short_hex() << " on port " << node.listen_port()
              << (is_sender ? " (sender)\n" : " (receiver, saving into " + dest_dir + ")\n");

    if (is_sender)
        node.connect(argv[2], static_cast<uint16_t>(std::stoi(argv[3])));

    // A receiver waits indefinitely; the sender exits once the transfer has ended.
    if (is_sender) {
        // on_dial_failed speaks of numeric addresses only. A host name that cannot be
        // looked up or reached is reported by nobody, hence a limit of our own.
        const auto give_up = std::chrono::steady_clock::now() + 30s;
        while (outcome == Outcome::Pending) {
            if (!connected && std::chrono::steady_clock::now() > give_up) {
                std::cout << "no connection to " << argv[2] << "\n";
                outcome = Outcome::Failed;
            }
            std::this_thread::sleep_for(100ms);
        }
    } else {
        std::cout << "waiting for incoming files (Ctrl-C to quit)\n";
        std::string line;
        std::getline(std::cin, line);  // block until EOF / a keypress
    }

    node.stop();
    return outcome == Outcome::Failed && is_sender ? 1 : 0;
}
