#pragma once

// UdpTransport: the UDP socket behind the DHT's Transport, on the event loop the DHT runs on.
//
//   auto transport = dht::UdpTransport::open(loop, 6881, "", AddressFamily::IPv4);
//   dht::Node node(**transport, id, /*ipv6=*/false);
//   (*transport)->receive([&](ByteView datagram, const Address& from) { ... });
//
// Only sends and receives: no DHT logic lives here. Used from the loop's thread.

#include "librats/core/address.h"
#include "librats/core/bytes.h"
#include "librats/core/result.h"
#include "librats/dht/transport.h"

#include <degitx/net/udp.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace librats::dht {

class UdpTransport final : public Transport {
public:
    using Received = std::function<void(ByteView datagram, const Address& from)>;

    // Binds `port` (0: any) at `bind_address` (empty: every address of `family`). When the port is
    // taken, or cannot be had for another reason, any other one is. Errc::invalid_argument for a
    // port out of range or an address that is none of the family's.
    [[nodiscard]] static Result<std::unique_ptr<UdpTransport>> open(degitx::async::EventLoop& loop,
                                                                    int port,
                                                                    const std::string& bind_address,
                                                                    AddressFamily family);

    UdpTransport(degitx::net::UdpSocket socket, std::uint16_t port)
        : socket_(std::move(socket)), port_(port) {}

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

    // Hands every datagram from now on to `received`, which may keep nothing of it.
    [[nodiscard]] Status receive(Received received);

    // A datagram the system does not take at once is lost, as on the way.
    void send(const Address& to, const std::vector<std::uint8_t>& datagram) override;

private:
    void read();

    // More than any KRPC message takes; a larger datagram is none and is dropped.
    std::array<std::byte, 4096> buffer_{};
    Received received_;
    degitx::net::UdpSocket socket_; // last: its callback uses the rest
    std::uint16_t port_;
};

} // namespace librats::dht
