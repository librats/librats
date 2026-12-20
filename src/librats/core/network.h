#pragma once

// What librats asks the operating system about the network: the addresses of this host, and those
// behind a host name.

#include "librats/core/address.h"
#include "librats/core/result.h"
#include "librats/util/rats_export.h"

#include <degitx/net/interfaces.hpp>

#include <initializer_list>
#include <string_view>
#include <vector>

namespace librats {

// The addresses of the network interfaces that are up, the loopback one included, IPv4 first.
// Empty when the system cannot tell (logged). Makes system calls but no network traffic.
[[nodiscard]] RATS_API std::vector<IpAddress> local_addresses();
// The same out of a list of interfaces.
[[nodiscard]] RATS_API std::vector<IpAddress>
local_addresses(const std::vector<degitx::net::NetworkInterface>& interfaces);

// The first address of `host` in the first of `families` it has one in, so
// {IpFamily::v6, IpFamily::v4} prefers IPv6 and {IpFamily::v4} takes nothing else. A numeric
// address answers for itself, without a lookup, if its family is among them.
//
// Blocks on the system's resolver, possibly for seconds: not for a thread that must not wait.
// Errc::not_found when there is no such name, or no address of those families.
[[nodiscard]] RATS_API Result<IpAddress> resolve_host(std::string_view host,
                                                      std::initializer_list<IpFamily> families);

} // namespace librats
