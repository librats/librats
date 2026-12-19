#pragma once

// MdnsDiscovery: finds the other nodes on the local network, and is found by them, by multicast
// DNS (mdns/mdns.h).
//
//   node.add_subsystem(std::make_unique<MdnsDiscovery>());
//
// It announces the node's listen port under a name made of its PeerId, and dials the nodes it
// hears of that the node is not connected to: at once when one is heard of for the first time or
// has been connected meanwhile, and one that cannot be reached, or speaks another protocol, less
// and less often. A node that does not listen only looks for others.
//
// It works on every network of the host, over IPv4 and IPv6, and follows the host from one
// network to another. Everything runs on the node's control loop.

#include "librats/core/address.h"
#include "librats/node/peer_network.h"
#include "librats/node/tasks.h"
#include "librats/util/rats_export.h"

#include <degitx/net/interfaces.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace librats {

class MdnsClient;
class Runtime;
struct MdnsService;

class RATS_API MdnsDiscovery final : public Subsystem {
public:
    struct Config {
        // The only one of its kind on the network. Empty: made of our PeerId.
        std::string instance_name;
    };

    MdnsDiscovery();
    explicit MdnsDiscovery(Config config);
    // On these networks in place of the host's.
    using Interfaces = std::function<Result<std::vector<degitx::net::NetworkInterface>>()>;
    MdnsDiscovery(Config config, Interfaces interfaces);
    ~MdnsDiscovery() override;

    void attach(NodeContext& ctx) override;
    // Fails when UDP port 5353 cannot be shared with whoever has it; not for want of a network.
    Status start() override;
    void stop() override;

    [[nodiscard]] bool is_running() const;

    // Whom to dial, and when: the nodes heard of, by their names. It has neither a clock nor a
    // network, so that it can be tested without them.
    class RATS_API Heard {
    public:
        using Clock = std::chrono::steady_clock;

        static constexpr std::size_t kMaxNodes = 1024;
        static constexpr std::size_t kMaxAddresses = 8;        // of one node
        static constexpr std::chrono::seconds kFirstPause{15}; // what a dial may take
        static constexpr std::chrono::minutes kLongestPause{10};
        static constexpr std::chrono::minutes kForgetAfter{10};

        // `name` announced itself at `address`. The address to dial now, if any.
        [[nodiscard]] std::optional<Address> announced(const std::string& name,
                                                       const Address& address, bool connected,
                                                       Clock::time_point now);
        // A dial came to nothing. Where else that node can be had at.
        [[nodiscard]] std::optional<Address> failed(const Address& address);
        void clear() { nodes_.clear(); }
        [[nodiscard]] std::size_t size() const noexcept { return nodes_.size(); }

    private:
        struct Node {
            std::vector<Address> addresses; // the one heard last first
            std::vector<Address> untried;   // of them, since the last announcement acted on
            std::optional<Address> dialed;
            Clock::time_point dialed_at;
            Clock::time_point dial_next; // not before
            Clock::duration pause = kFirstPause;
            Clock::time_point heard_at;
        };
        std::map<std::string, Node> nodes_;
    };

private:
    void on_service(const MdnsService& service);
    void on_dial_failed(const Address& address);

    Config config_;
    Interfaces interfaces_;
    PeerNetwork* network_ = nullptr;
    Runtime* runtime_ = nullptr;

    std::mutex mutex_;
    Heard heard_; // guarded by mutex_

    std::unique_ptr<MdnsClient> client_; // the control loop's, while running
    std::optional<Tasks> tasks_;         // while running
};

} // namespace librats
