#pragma once

/**
 * @file host_events.h
 * @brief Node-level event types published on the EventBus.
 *
 * These describe things that happen to the *host* the node runs on (as opposed to
 * the peer mesh), which several subsystems may want to react to independently.
 * They are plain value types; a subsystem subscribes via `ctx.events.on<...>()`.
 */

#include "librats/core/address.h"
#include "librats/nat/port_mapping.h"

#include <cstdint>
#include <optional>
#include <vector>

namespace librats {

/// The set of local interface addresses changed — an interface came up/down, an
/// IP was added/removed, the default route flipped (Wi-Fi↔cellular, VPN, dock,
/// wake-from-sleep). Long-lived nodes react by renewing port mappings and
/// re-discovering/re-announcing their public endpoint, which would otherwise go
/// stale. Emitted by the Node on its control loop, two seconds after the first
/// sign of a change: do not block.
struct NetworkChanged {
    std::vector<IpAddress> local_addresses;  ///< new, full list of local IPs
};

/// The router forwards a public port to the node's listen port (UPnP / NAT-PMP):
/// what a peer outside is to dial over `protocol`. Emitted by PortMappingService
/// on the node's control loop each time such a port is opened or kept open, and
/// with `external_port` 0 once no router forwards one any more; one discovery
/// announces it (DhtDiscovery). NetworkChanged ends it too, without saying so
/// here: the port is told again when a router has opened it anew.
struct PortMapped {
    PortMapProtocol          protocol = PortMapProtocol::UDP;
    std::optional<IpAddress> external_ip;    ///< if the router says
    uint16_t                 external_port = 0;
};

} // namespace librats
