#include "librats/core/network.h"

#include "librats/core/log.h"

#include <degitx/net/resolve.hpp>

#include <algorithm>
#include <optional>
#include <utility>

namespace librats {

std::vector<IpAddress> local_addresses() {
    const auto interfaces = degitx::net::network_interfaces();
    if (!interfaces) {
        DEGITX_LOG_WARN(kLogNetwork, "cannot list the local addresses: {}",
                        interfaces.error().message());
        return {};
    }
    return local_addresses(*interfaces);
}

std::vector<IpAddress>
local_addresses(const std::vector<degitx::net::NetworkInterface>& interfaces) {
    std::vector<IpAddress> addresses;
    for (const degitx::net::NetworkInterface& nic : interfaces) {
        if (!nic.up) {
            continue;
        }
        for (const degitx::net::InterfaceAddress& address : nic.addresses) {
            addresses.push_back(address.ip);
        }
    }
    std::ranges::stable_partition(addresses, &IpAddress::is_v4);
    return addresses;
}

Result<IpAddress> resolve_host(std::string_view host, std::initializer_list<IpFamily> families) {
    std::optional<Error> failure;
    for (const IpFamily family : families) {
        auto addresses = degitx::net::resolve_blocking(host, {.family = family});
        if (addresses) {
            return addresses->front();
        }
        DEGITX_LOG_DEBUG(kLogNetwork, "{}", addresses.error().message());
        if (!failure) {
            failure = std::move(addresses).error();
        }
    }
    return failure ? *std::move(failure) : Error{Errc::invalid_argument, "no address family"};
}

} // namespace librats
