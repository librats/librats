// 11_custom_subsystem — a feature of your own, built the way librats' own are.
//
// Everything beyond the bare Node (PubSub, FileTransfer, the DHT...) is a Subsystem:
// a class that is attached before start() and reaches the node only through the
// NodeContext it is given. Nothing about them is special to librats, so an
// application can put its own protocol into one, and use it in several programs.
//
// This one, Nicknames, gives peers names. Each node tells every peer its name when
// they connect, and name_of() says what a peer is called. The chat around it is
// 01_chat, with names in place of ids.
//
//   custom_subsystem <listen_port> <name> [connect_host connect_port]
//
//   ./custom_subsystem 9000 alice
//   ./custom_subsystem 9001 bob 127.0.0.1 9000
//
// A subsystem that has to wait or do something every so often runs on the node's own
// event loop: src/librats/subsystems/ping_service.{h,cpp} is the one to copy then.

#include <librats/node/node.h>
#include <librats/node/node_context.h>

#include <iostream>
#include <mutex>
#include <string>
#include <unordered_map>

using namespace librats;

class Nicknames final : public Subsystem {
public:
    explicit Nicknames(std::string own_name) : own_name_(std::move(own_name)) {}

    // Called once, before the first start(). The place to register handlers, and the
    // only one. They run on network threads, and only while the node does: the node
    // sees to that, there is nothing to unregister.
    void attach(NodeContext& ctx) override {
        network_ = &ctx.network;

        network_->on(kType, [this](const Peer& peer, ByteView payload) { on_name(peer.id(), payload); });

        network_->on_peer_connected([this](const Peer& peer) { introduce(peer.id()); });
        // The peer now is on another connection, and what was on its way over the old
        // one may be lost. What is said once has to be said again.
        network_->on_peer_rerouted([this](const Peer& peer) { introduce(peer.id()); });

        network_->on_peer_disconnected([this](const PeerId& id, CloseReason) {
            std::lock_guard<std::mutex> lock(mutex_);
            names_.erase(id);
        });
    }

    // An error here fails node.start(), with this message.
    Status start() override {
        if (own_name_.empty() || own_name_.size() > kMaxName)
            return Error{Errc::invalid_argument, "Nicknames: a name is 1 to 32 bytes long"};
        return {};
    }

    // Peers that go as the node stops are not reported, so forget them all.
    void stop() override {
        std::lock_guard<std::mutex> lock(mutex_);
        names_.clear();
    }

    // What the application calls, from any thread. A peer's name takes a moment to
    // arrive after it connects; until then it goes by its id.
    std::string name_of(const PeerId& id) const {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = names_.find(id);
        return it != names_.end() ? it->second : id.short_hex();
    }

private:
    // Which messages are ours, the same number on every node. librats' own count up
    // from 1 (MessageType in wire/frame.h), so take one far away from them.
    static constexpr MessageType kType    = static_cast<MessageType>(200);
    static constexpr size_t      kMaxName = 32;

    void introduce(const PeerId& id) { network_->send(id, kType, ByteView(own_name_)); }

    // The payload is whatever the peer chose to send. Check it before keeping it.
    void on_name(const PeerId& id, ByteView payload) {
        if (payload.empty() || payload.size() > kMaxName) return;
        std::lock_guard<std::mutex> lock(mutex_);
        names_[id] = std::string(reinterpret_cast<const char*>(payload.data()), payload.size());
    }

    const std::string own_name_;
    PeerNetwork*      network_ = nullptr;

    // Written on network threads, read on the application's.
    mutable std::mutex                                    mutex_;
    std::unordered_map<PeerId, std::string, PeerId::Hash> names_;
};

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: " << argv[0] << " <listen_port> <name> [connect_host connect_port]\n";
        return 1;
    }

    NodeConfig config;
    config.listen_port  = static_cast<uint16_t>(std::stoi(argv[1]));
    config.bind_address = "::";

    Node node(config);

    // Attached like any other; the node owns it.
    auto* names = node.add_subsystem(std::make_unique<Nicknames>(argv[2]));

    node.on_peer_connected([](const Peer& peer) {
        std::cout << "[+] connected: " << peer.id().short_hex() << "\n";
    });
    node.on("chat", [names](const Peer& peer, ByteView data) {
        std::cout << names->name_of(peer.id()) << ": "
                  << std::string(reinterpret_cast<const char*>(data.data()), data.size()) << "\n";
    });

    if (Status started = node.start(); !started) {
        std::cerr << "failed to start node: " << started.error().message() << "\n";
        return 1;
    }
    std::cout << "node " << node.local_id().short_hex() << " on port " << node.listen_port() << "\n";

    if (argc >= 5)
        node.connect(argv[3], static_cast<uint16_t>(std::stoi(argv[4])));

    std::cout << "type a message (Ctrl-D to quit)\n";
    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty())
            node.broadcast("chat", ByteView(line));
    }

    node.stop();
    return 0;
}
