#pragma once

// TcpLink: a Link over a kernel TCP socket.
//
// Reliability, order and congestion control are the kernel's, so this only says in a Link's words
// what the socket answers. The link owns the socket and hears from it directly; destroying the
// link closes it.

#include "librats/core/io_events.h"
#include "librats/transport/link.h"

#include <degitx/net/tcp.hpp>

#include <cstdint>

namespace librats {

class Reactor;

class TcpLink final : public Link {
public:
    // How much the kernel may hold that it has not sent: what one wake-up can send at a gigabit and
    // then some, so that the socket never runs dry between writes, while a message behind a bulk
    // transfer waits behind this much of it and not behind a whole send buffer.
    static constexpr int kUnsentLimit = 128 * 1024;

    // `socket`, on the reactor's loop, is connected or, from TcpSocket::start_connect(), about to
    // be.
    TcpLink(degitx::net::TcpSocket socket, Reactor& reactor);

    // Has the socket's events delivered to the connection attach() named. An outbound one first
    // waits for its connect to end. Once, before the connection is adopted.
    [[nodiscard]] degitx::Status watch(ConnRole role);

    // — Link —
    [[nodiscard]] TransportKind kind() const noexcept override { return TransportKind::Tcp; }
    void attach(ConnId id) override { id_ = id; }
    IoResult read(degitx::net::MutableBuffer into) override;
    IoResult write(std::span<const degitx::net::ConstBuffer> slices) override;
    bool connect_completed() override;
    void want_write(bool on) override;
    [[nodiscard]] std::optional<Address> remote_endpoint() const override;
    // The kernel's own congestion state (TCP_INFO). Linux only; elsewhere nothing is measured, and
    // a sample carries what StreamTransport counts itself.
    [[nodiscard]] PathStats path_stats() const override;
    // Nothing to say on the wire: the socket closes with the link, and that sends the FIN.
    void close(CloseReason /*reason*/) override {}

private:
    degitx::net::TcpSocket socket_;
    Reactor* reactor_;
    ConnId id_ = kInvalidConnId;
    IoEvents events_; // the last ones: how a connect ended is read from them
};

} // namespace librats
