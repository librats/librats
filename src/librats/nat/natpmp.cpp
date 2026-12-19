#include "librats/nat/natpmp.h"

#include "librats/core/bytes.h"
#include "librats/core/log.h"

#include <degitx/async/offload.hpp>
#include <degitx/async/timeout.hpp>
#include <degitx/core/byte_io.hpp>
#include <degitx/net/udp.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <format>
#include <span>
#include <string>
#include <utility>

// A reference given to a task here outlives it: PortMapper's contract.
// NOLINTBEGIN(cppcoreguidelines-avoid-reference-coroutine-parameters): see above

namespace librats {

namespace async = degitx::async;
namespace net = degitx::net;

namespace {

constexpr std::uint8_t kVersion = 0;
constexpr std::uint8_t kGetExternalIp = 0;
constexpr std::uint8_t kMapUdp = 1;
constexpr std::uint8_t kMapTcp = 2;
constexpr std::uint8_t kReply = 0x80; // added to the request's op

// A request is repeated after this long, then after twice as long each time, as the RFC has it;
// but not for its 64 seconds: a router on the local network that says nothing for four will not.
constexpr std::chrono::milliseconds kFirstWait{250};
constexpr std::chrono::milliseconds kLastWait{2000};

// What a port is opened for when no time is given: there is no "for good" here.
constexpr std::chrono::seconds kDefaultLease{3600};

struct Reply {
    Address from;
    std::vector<std::uint8_t> body; // what follows the header
};

// [version][op][result:u16][epoch:u32]: the result, and where the body begins. Nothing for a
// datagram that is no reply to `op`.
std::optional<std::uint16_t> read_header(degitx::ByteReader& in, std::uint8_t op) {
    const auto version = in.read_be<std::uint8_t>();
    const auto reply_op = in.read_be<std::uint8_t>();
    const auto result = in.read_be<std::uint16_t>();
    if (!version || !reply_op || !result || !in.skip(4) || *version != kVersion ||
        *reply_op != (op | kReply)) {
        return std::nullopt;
    }
    return result;
}

Error refusal(std::uint16_t result) {
    switch (result) {
    case 1:
        return {Errc::unsupported, "NAT-PMP: the router speaks another version"};
    case 2:
        return {Errc::permission_denied, "NAT-PMP: port mapping is turned off in the router"};
    case 3:
        return {Errc::network_unreachable, "NAT-PMP: the router has no network itself"};
    case 4:
        return {Errc::resource_exhausted, "NAT-PMP: the router has no mapping left to give"};
    case 5:
        return {Errc::unsupported, "NAT-PMP: the router does not know the request"};
    default:
        return {Errc::protocol_error, std::format("NAT-PMP: the router's result is {}", result)};
    }
}

// Sends `request` to each of `routers`, again and again, until one answers it: with the body
// beginning with `echo`, which tells a reply from that to another request.
async::Task<Result<Reply>> ask(std::vector<Address> routers, std::vector<std::uint8_t> request,
                               std::vector<std::uint8_t> echo) {
    async::EventLoop& loop = co_await async::current_loop();
    DEGITX_CO_TRY_ASSIGN(
        net::UdpSocket socket,
        net::UdpSocket::bind(loop, Address{.ip = IpAddress::any(net::IpFamily::v4), .port = 0}));

    const net::ConstBuffer question = ByteView(request).as_bytes();
    std::array<std::byte, 64> buffer{};
    for (auto wait = kFirstWait; wait <= kLastWait; wait *= 2) {
        Status sent;
        bool any_sent = false;
        for (const Address& router : routers) {
            sent = co_await socket.send_to(question, router);
            any_sent = any_sent || sent;
        }
        if (!any_sent) {
            co_return std::move(sent).error().with_context("NAT-PMP");
        }

        const auto until = loop.clock().now() + wait;
        while (true) {
            const Result<net::Datagram> datagram =
                co_await async::with_deadline(socket.receive_from(buffer), until);
            if (datagram == Errc::timed_out) {
                break;
            }
            if (!datagram) {
                co_return datagram.error();
            }
            // Only the router's word counts, not that of anyone who can reach this port.
            if (std::ranges::find(routers, datagram->from) == routers.end()) {
                continue;
            }
            degitx::ByteReader in{std::span(buffer).first(datagram->size)};
            const auto result = read_header(in, request[1]);
            if (!result) {
                continue;
            }
            const ByteView body = to_uint8(in.remaining_bytes());
            if (*result != 0) {
                co_return refusal(*result);
            }
            if (body.size() < echo.size() ||
                !std::ranges::equal(echo, ByteView(body.data(), echo.size()))) {
                continue;
            }
            co_return Reply{.from = datagram->from, .body = {body.begin(), body.end()}};
        }
    }
    co_return Error{Errc::timed_out, "NAT-PMP: no answer from " + routers.front().to_string()};
}

async::Task<Result<Reply>> ask_external_ip(std::vector<Address> routers) {
    return ask(std::move(routers), {kVersion, kGetExternalIp}, {});
}

async::Task<Result<Reply>> ask_to_map(Address router, PortMapping mapping,
                                      std::uint16_t external_port, std::chrono::seconds lease) {
    const std::uint8_t op = mapping.protocol == PortMapProtocol::UDP ? kMapUdp : kMapTcp;
    std::vector<std::uint8_t> request{kVersion, op};
    degitx::append_be(request, std::uint16_t{0}); // reserved
    degitx::append_be<std::uint16_t>(request, mapping.internal_port);
    degitx::append_be<std::uint16_t>(request, external_port);
    degitx::append_be(request, static_cast<std::uint32_t>(lease.count()));
    std::vector<std::uint8_t> echo;
    degitx::append_be<std::uint16_t>(echo, mapping.internal_port);
    co_return co_await ask({router}, std::move(request), std::move(echo));
}

// The gateways of the default routes, then a guess for each interface: the routing table cannot be
// read everywhere (iOS), and behind a VPN its default route is not the way to the router at home.
std::vector<Address> likely_routers() {
    std::vector<Address> routers;
    const auto add = [&routers](const IpAddress& ip) {
        const Address router{.ip = ip, .port = kNatPmpPort};
        if (ip.is_v4() && std::ranges::find(routers, router) == routers.end()) {
            routers.push_back(router);
        }
    };
    if (const auto gateways = net::default_gateways()) {
        std::ranges::for_each(*gateways, add);
    } else {
        DEGITX_LOG_DEBUG(kLogNatpmp, "{}", gateways.error().message());
    }
    if (const auto interfaces = net::network_interfaces()) {
        for (const net::NetworkInterface& nic : *interfaces) {
            for (const net::InterfaceAddress& address : nic.addresses) {
                if (const auto ip = nic.up ? likely_gateway(address) : std::nullopt) {
                    add(*ip);
                }
            }
        }
    }
    return routers;
}

} // namespace

std::optional<IpAddress> likely_gateway(const net::InterfaceAddress& address) {
    const IpAddress ip = address.ip;
    // A prefix of 31 or 32 bits is a point-to-point link; 0 is an unknown one.
    if (!ip.is_v4() || ip.is_loopback() || ip.is_link_local() || address.prefix_length == 0 ||
        address.prefix_length > 30) {
        return std::nullopt;
    }
    const std::uint32_t network =
        ip.v4_value() & (~std::uint32_t{0} << (32 - address.prefix_length));
    const IpAddress first = IpAddress::v4(network + 1);
    if (first == ip) {
        return std::nullopt; // that is this host
    }
    return first;
}

async::Task<Status> NatPmpMapper::find_router(async::ThreadPool& pool) {
    // On the pool: the system is quick to say as a rule, but the connections wait for this loop.
    std::vector<Address> routers = routers_;
    if (routers.empty()) {
        routers = co_await async::offload(pool, likely_routers);
    }
    if (routers.empty()) {
        co_return Error{Errc::not_found, "NAT-PMP: this host's network has no router"};
    }
    // All at once: whichever answers is the one.
    const Result<Reply> reply = co_await ask_external_ip(std::move(routers));
    if (!reply) {
        co_return reply.error();
    }
    router_ = reply->from;
    DEGITX_LOG_DEBUG(kLogNatpmp, "The router at {} speaks NAT-PMP", router_.ip.to_string());
    co_return {};
}

async::Task<Result<IpAddress>> NatPmpMapper::external_ip() {
    std::vector<Address> router(1, router_);
    DEGITX_CO_TRY_ASSIGN(const Reply reply, co_await ask_external_ip(std::move(router)));
    const auto ip =
        degitx::ByteReader(std::as_bytes(std::span(reply.body))).read_be<std::uint32_t>();
    if (!ip) {
        co_return Error{Errc::protocol_error, "NAT-PMP: a reply without the external address"};
    }
    co_return IpAddress::v4(*ip);
}

async::Task<Result<std::chrono::seconds>> NatPmpMapper::open(PortMapping& mapping,
                                                             std::chrono::seconds lease) {
    if (mapping.state == PortMapping::State::Closed) {
        mapping.state = PortMapping::State::Asked;
    }
    if (lease == std::chrono::seconds::zero()) {
        lease = kDefaultLease;
    }
    const Result<Reply> reply = co_await ask_to_map(router_, mapping, mapping.external_port, lease);
    if (!reply) {
        if (reply != Errc::timed_out && reply != Errc::cancelled) {
            mapping.state = PortMapping::State::Closed;
        }
        co_return reply.error();
    }
    degitx::ByteReader in(std::as_bytes(std::span(reply->body)));
    const bool whole = in.skip(sizeof(std::uint16_t)); // our port
    const auto external_port = in.read_be<std::uint16_t>();
    const auto granted = in.read_be<std::uint32_t>();
    if (!whole || !external_port || !granted || *external_port == 0 || *granted == 0) {
        co_return Error{Errc::protocol_error, "NAT-PMP: a reply without the port or its lease"};
    }
    mapping.external_port = *external_port;
    mapping.state = PortMapping::State::Open;
    co_return std::chrono::seconds{*granted};
}

async::Task<Status> NatPmpMapper::close(PortMapping mapping) {
    // For no time at all, with port 0: the router goes by our address and port, so this cannot
    // take what is another's.
    const Result<Reply> reply =
        co_await ask_to_map(router_, mapping, 0, std::chrono::seconds::zero());
    co_return reply ? Status{} : Status{reply.error()};
}

} // namespace librats

// NOLINTEND(cppcoreguidelines-avoid-reference-coroutine-parameters)
