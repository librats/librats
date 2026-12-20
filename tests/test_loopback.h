#pragma once

// Sockets on 127.0.0.1 for tests of the transport, and a loop for them.

#include "librats/core/address.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/task.hpp>
#include <degitx/async/when.hpp>
#include <degitx/net/tcp.hpp>
#include <degitx/net/udp.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <utility>

namespace librats_test {

inline std::unique_ptr<degitx::async::EventLoop> make_loop() {
    return degitx::async::EventLoop::create().value();
}

// Port 0: any free one.
inline librats::Address loopback(uint16_t port = 0) {
    return {.ip = librats::IpAddress::v4(127, 0, 0, 1), .port = port};
}

inline degitx::net::TcpListener loopback_listener(degitx::async::EventLoop& loop) {
    return degitx::net::TcpListener::listen(loop, loopback(), {.backlog = 1024}).value();
}

inline degitx::net::UdpSocket loopback_udp(degitx::async::EventLoop& loop, uint16_t port = 0,
                                           const degitx::net::UdpOptions& options = {}) {
    return degitx::net::UdpSocket::bind(loop, loopback(port), options).value();
}

// The two ends of a connection, on a loop that nobody runs yet.
inline std::pair<degitx::net::TcpSocket, degitx::net::TcpSocket>
tcp_pair(degitx::async::EventLoop& loop) {
    using degitx::net::TcpListener;
    using degitx::net::TcpSocket;
    auto listener = TcpListener::listen(loop, loopback()).value();
    auto [a, b] = degitx::async::sync_wait(
        loop, degitx::async::when_all(TcpSocket::connect(listener.local_address().value()),
                                      listener.accept()));
    return {std::move(a).value(), std::move(b).value()};
}

template <class Socket>
uint16_t port_of(const Socket& socket) {
    return socket.local_address().value().port;
}

} // namespace librats_test
