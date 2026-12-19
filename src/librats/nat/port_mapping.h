#pragma once

// What asking a router to forward a port is about, whichever protocol asks: the words shared by
// the two that librats speaks (UPnP, NAT-PMP), PortMappingService, and what it tells others.

#include "librats/core/address.h"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace librats {

// The transport whose port is forwarded.
enum class PortMapProtocol : std::uint8_t {
    TCP,
    UDP
};

// The way the router was asked.
enum class PortMapTransport : std::uint8_t {
    UPnP,
    NatPMP
};

[[nodiscard]] constexpr const char* to_string(PortMapProtocol protocol) noexcept {
    return protocol == PortMapProtocol::TCP ? "TCP" : "UDP";
}

[[nodiscard]] constexpr const char* to_string(PortMapTransport transport) noexcept {
    return transport == PortMapTransport::UPnP ? "UPnP" : "NAT-PMP";
}

// The outcome of one attempt to open a port, or to keep it open.
struct PortMapResult {
    PortMapTransport transport = PortMapTransport::UPnP;
    PortMapProtocol protocol = PortMapProtocol::TCP;
    bool success = false;
    std::uint16_t internal_port = 0;      // ours
    std::uint16_t external_port = 0;      // the router's; it may have picked another than ours
    std::optional<IpAddress> external_ip; // the router's outside, when it says
    std::string error;                    // why not
};

// Runs on one of the node's network threads: it must not block.
using PortMapCallback = std::function<void(const PortMapResult&)>;

struct PortMappingConfig {
    bool enabled = true;
    // Both are tried side by side; a router usually knows at least one of them, if any.
    bool enable_upnp = true;
    bool enable_natpmp = true;
    // How long the router is asked to keep a port open. It is asked again at half that time, so
    // this is how long the port stays open after a node that could not close it. 0: until told
    // otherwise (UPnP), an hour (NAT-PMP, which has no such thing).
    std::uint32_t lease_duration_seconds = 3600;
};

} // namespace librats
