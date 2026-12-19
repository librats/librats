#pragma once

// Addresses as librats names them: libdegitx's IpAddress and Address, and HostAddress for a
// target that still has a host name.
//
//   IpAddress    a numeric IPv4 or IPv6 address; a default one is 0.0.0.0
//   Address      an IpAddress (`ip`) and a port: what a socket sends to and a peer is dialed at
//   HostAddress  a host name or a numeric address and a port, as a user or a config file gives
//                them; becomes an Address once the name is resolved
//
// There is no "no address" value: where an address may be missing, say std::optional. An
// Address taken from a peer or a user may still lead nowhere (0.0.0.0, port 0): ask
// is_dialable() before using it as a target.

#include <degitx/net/address.hpp>
#include <degitx/net/ip_address.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>

namespace librats {

using degitx::net::Address;
using degitx::net::IpAddress;
using degitx::net::IpFamily;

// Whether `address` can be dialed at all: an IP other than the wildcard, and a port.
[[nodiscard]] constexpr bool is_dialable(const Address& address) noexcept {
    return address.port != 0 && !address.ip.is_unspecified();
}

// `ip` as another host knows it: the zone of a link-local address is this host's own number for
// one of its interfaces, so it is in no message, and an address out of one is compared without it.
[[nodiscard]] inline IpAddress without_zone(const IpAddress& ip) noexcept {
    if (ip.scope_id() == 0) {
        return ip;
    }
    std::array<std::uint8_t, 16> bytes{};
    std::ranges::transform(ip.bytes(), bytes.begin(),
                           [](std::byte b) { return std::to_integer<std::uint8_t>(b); });
    return IpAddress::v6(bytes);
}

// What a socket is bound for.
enum class AddressFamily : std::uint8_t {
    IPv4,
    IPv6,
    DualStack, // an IPv6 socket that takes IPv4 too
};

// Whether a socket of `family` can send to such an address at all. Ask before dialing: on a
// datagram socket the refusal comes per packet and says nothing of the destination, so a peer that
// cannot be reached looks like one that is slow to answer.
[[nodiscard]] constexpr bool family_can_reach(AddressFamily family, bool to_v6) noexcept {
    return family == AddressFamily::DualStack || (family == AddressFamily::IPv6) == to_v6;
}

struct HostAddress {
    std::string host; // a name or a numeric address, without brackets
    std::uint16_t port = 0;

    // "host:port", "a.b.c.d:port" or "[v6]:port" with a port from 1 to 65535. The host is not
    // looked at: whether it names anything is the resolver's to say.
    [[nodiscard]] static std::optional<HostAddress> parse(std::string_view text) {
        const auto parts = degitx::net::split_host_port(text);
        if (!parts || parts->port == 0) {
            return std::nullopt;
        }
        return HostAddress{.host = std::string(parts->host), .port = parts->port};
    }

    // The inverse of parse(): brackets around a host that has a ':' (an IPv6 address).
    [[nodiscard]] std::string to_string() const {
        return host.find(':') != std::string::npos ? std::format("[{}]:{}", host, port)
                                                   : std::format("{}:{}", host, port);
    }

    friend bool operator==(const HostAddress&, const HostAddress&) = default;
};

} // namespace librats
