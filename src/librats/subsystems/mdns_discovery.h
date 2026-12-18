#pragma once

/**
 * @file mdns_discovery.h
 * @brief Local-network peer discovery via mDNS — a thin adapter, not a rewrite.
 *
 * Wraps MdnsClient as a Subsystem. On start it announces the node's listen port as
 * an mDNS service and browses for the same service type, dialing the instances it
 * hears of through the node. An instance is known by its name, derived from the
 * node's PeerId, so that two nodes on one host tell each other apart. A node that
 * does not listen only browses.
 */

#include "librats/util/rats_export.h"
#include "librats/node/peer_network.h"
#include "librats/mdns/mdns.h"

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_set>

namespace librats {

class RATS_API MdnsDiscovery final : public Subsystem {
public:
    struct Config {
        std::string instance_name = "";  ///< must be unique on the network; empty → derived from our PeerId
    };

    MdnsDiscovery();
    explicit MdnsDiscovery(Config config);
    ~MdnsDiscovery() override;

    void attach(NodeContext& ctx) override;
    Status start() override;
    void stop() override;

    bool is_running() const;

private:
    void on_service(const MdnsService& service);

    Config                     config_;
    PeerNetwork*               network_ = nullptr;
    std::unique_ptr<MdnsClient> mdns_;
    std::atomic<bool>          running_{false};

    std::mutex                      dialed_mutex_;
    std::unordered_set<Address> dialed_;  ///< peers we've already dialed
};

} // namespace librats
