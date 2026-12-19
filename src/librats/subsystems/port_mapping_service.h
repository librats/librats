#pragma once

// PortMappingService: asks the home router to forward the node's port to it, so that peers
// outside can dial a node behind a NAT.
//
//   auto mapping = std::make_unique<PortMappingService>();
//   mapping->on_result([](const PortMapResult& result) { ... });   // optional
//   node.add_subsystem(std::move(mapping));
//
// The port is forwarded for each transport the node listens on, TCP and UDP: they share one port,
// and UDP is what a dial tries first. A UDP mapping helps a hole punch too: with it the router
// sends the node's datagrams out from one fixed port, whoever they go to (nat_status.h).
//
// UPnP and NAT-PMP are tried side by side, each on its own: look for a router that speaks it, ask
// it for the ports, ask again before they run out. Whatever fails, there is no router or it has
// just been restarted, is begun again after a pause: 15 seconds, then twice as long each time, up
// to half an hour. A change of this host's network begins it again at once. stop() gives the ports
// back, and waits no longer than a second for each.
//
// Everything runs on the node's control loop, so on_result's callback must not block.

#include "librats/nat/port_mapper.h"
#include "librats/nat/port_mapping.h"
#include "librats/node/peer_network.h"
#include "librats/node/tasks.h"
#include "librats/util/rats_export.h"

#include <degitx/async/sync.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>

namespace librats {

class EventBus;
class Runtime;

class RATS_API PortMappingService final : public Subsystem {
public:
    explicit PortMappingService(PortMappingConfig config = {});
    // With these in place of UPnP and NAT-PMP as `config` has them.
    PortMappingService(PortMappingConfig config, std::vector<std::unique_ptr<PortMapper>> mappers);
    ~PortMappingService() override;

    void attach(NodeContext& ctx) override;
    Status start() override;
    void stop() override;

    // Called with the outcome of each attempt: a port opened, kept open, or not. Set it before
    // the node starts.
    void on_result(PortMapCallback callback) { on_result_ = std::move(callback); }

    // Where peers outside reach the node over `protocol`; nothing while no router forwards it, or
    // only one that is itself behind a NAT. A router may forward one protocol and not the other.
    // Any thread.
    [[nodiscard]] std::optional<Address>
    mapped_public_address(PortMapProtocol protocol = PortMapProtocol::TCP) const;

private:
    // What one mapper has got for one protocol.
    struct PublicPort {
        std::optional<IpAddress> ip;
        std::uint16_t port = 0; // 0: nothing
    };
    static constexpr std::size_t kProtocols = 2;

    degitx::async::Task<void> run();
    // One mapper's life until it is cancelled.
    degitx::async::Task<void> keep_ports_open(PortMapper& mapper, std::size_t index);
    // The part of it with one router: ends with what went wrong. `opened`: not before that router
    // had opened a port.
    degitx::async::Task<Status> use_router(PortMapper& mapper, std::size_t index,
                                           std::vector<PortMapping>& mappings, bool& opened);

    [[nodiscard]] std::vector<PortMapping> wanted() const;
    void report(const PortMapResult& result);
    void remember(std::size_t index, PortMapProtocol protocol, const PublicPort& found);
    // Tells the other subsystems what there is now for `protocol`.
    void announce(PortMapProtocol protocol);
    // The first there is.
    [[nodiscard]] PublicPort best(PortMapProtocol protocol) const;

    PortMappingConfig config_;
    std::vector<std::unique_ptr<PortMapper>> mappers_;
    PortMapCallback on_result_;
    PeerNetwork* network_ = nullptr;
    EventBus* events_ = nullptr;
    Runtime* runtime_ = nullptr;

    mutable std::mutex mutex_;
    std::vector<std::array<PublicPort, kProtocols>> public_; // by mapper; guarded by mutex_

    // The control loop's.
    std::array<bool, kProtocols> announced_{};
    bool double_nat_warned_ = false;
    degitx::async::Event network_changed_;

    std::optional<Tasks> tasks_; // while running
};

} // namespace librats
