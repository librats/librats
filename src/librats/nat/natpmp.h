#pragma once

// NAT-PMP (RFC 6886): a router forwards a port when asked by a datagram of twelve bytes. Home
// routers that came from Apple, and those with miniupnpd, speak it.

#include "librats/nat/port_mapper.h"
#include "librats/util/rats_export.h"

#include <degitx/net/interfaces.hpp>

#include <chrono>
#include <cstdint>
#include <optional>
#include <vector>

namespace librats {

// The port a router listens on for it.
inline constexpr std::uint16_t kNatPmpPort = 5351;

// The router an IPv4 network most likely has: its first host address (192.168.1.1 in
// 192.168.1.0/24). Nothing for an address that is not on such a network (IPv6, loopback,
// link-local, point-to-point), or that is the first host itself.
[[nodiscard]] RATS_API std::optional<IpAddress>
likely_gateway(const degitx::net::InterfaceAddress& address);

class RATS_API NatPmpMapper final : public PortMapper {
public:
    // Looks for the router: the gateways of the default routes, then likely_gateway() of each
    // interface.
    NatPmpMapper() = default;
    // Asks this one only.
    explicit NatPmpMapper(const Address& router) : routers_{router} {}

    [[nodiscard]] PortMapTransport transport() const noexcept override {
        return PortMapTransport::NatPMP;
    }
    [[nodiscard]] degitx::async::Task<Status> find_router(degitx::async::ThreadPool& pool) override;
    [[nodiscard]] degitx::async::Task<Result<IpAddress>> external_ip() override;
    [[nodiscard]] degitx::async::Task<Result<std::chrono::seconds>>
    open(PortMapping& mapping, std::chrono::seconds lease) override;
    [[nodiscard]] degitx::async::Task<Status> close(PortMapping mapping) override;

private:
    std::vector<Address> routers_; // given; empty: look for them
    Address router_;               // the one that answered
};

} // namespace librats
