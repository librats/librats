#include "librats/dht/udp_transport.h"

#include "librats/core/log.h"

#include <format>
#include <optional>
#include <span>
#include <utility>

namespace librats::dht {

namespace net = degitx::net;

namespace {

// Datagrams taken in one go, before others on the loop have their turn. The loop comes back for
// the rest.
constexpr int kMaxPerRead = 256;

} // namespace

Result<std::unique_ptr<UdpTransport>> UdpTransport::open(degitx::async::EventLoop& loop, int port,
                                                         const std::string& bind_address,
                                                         AddressFamily family) {
    if (!std::in_range<std::uint16_t>(port)) {
        return Error{Errc::invalid_argument, std::format("{} is not a port", port)};
    }
    const IpFamily ip_family = family == AddressFamily::IPv6 ? IpFamily::v6 : IpFamily::v4;
    Address address{.ip = IpAddress::any(ip_family), .port = static_cast<std::uint16_t>(port)};
    if (!bind_address.empty()) {
        const auto ip = IpAddress::parse(bind_address);
        if (!ip || ip->family() != ip_family) {
            return Error{Errc::invalid_argument,
                         std::format("\"{}\" is not an {} address", bind_address,
                                     ip_family == IpFamily::v6 ? "IPv6" : "IPv4")};
        }
        address.ip = *ip;
    }

    auto socket = net::UdpSocket::bind(loop, address);
    if (!socket && port != 0) {
        DEGITX_LOG_WARN(kLogDht, "{}; taking any free port", socket.error().message());
        address.port = 0;
        socket = net::UdpSocket::bind(loop, address);
    }
    if (!socket) {
        return std::move(socket).error();
    }
    const auto bound = socket->local_address();
    if (!bound) {
        return bound.error();
    }
    return std::make_unique<UdpTransport>(*std::move(socket), bound->port);
}

Status UdpTransport::receive(Received received) {
    received_ = std::move(received);
    return socket_.watch(degitx::async::Interest::read,
                         [this](degitx::async::IoEvents) { read(); });
}

void UdpTransport::read() {
    for (int i = 0; i < kMaxPerRead; ++i) {
        const auto received = socket_.try_receive_from(buffer_);
        if (!received) {
            DEGITX_LOG_DEBUG(kLogDht, "{}", received.error().message());
            return;
        }
        const std::optional<net::Datagram>& datagram = *received;
        if (!datagram) {
            return; // no more for now
        }
        if (!datagram->truncated) {
            received_(to_uint8(std::span<const std::byte>(buffer_).first(datagram->size)),
                      datagram->from);
        }
    }
}

void UdpTransport::send(const Address& to, const std::vector<std::uint8_t>& datagram) {
    if (const auto sent = socket_.try_send_to(ByteView(datagram).as_bytes(), to); !sent) {
        DEGITX_LOG_DEBUG(kLogDht, "{}", sent.error().message());
    }
}

} // namespace librats::dht
