#pragma once

// Sockets a test uses by itself, on 127.0.0.1 and without a loop to run: a call returns when it is
// done or its time is up. For the other end of what is tested, often on a thread of its own.
//
//   test::UdpEnd tracker;                              // any free port
//   Address from;
//   const Bytes request = tracker.receive(from, 10s);  // empty: nothing came
//   tracker.send(answer, from);
//
//   test::TcpServer server;
//   test::TcpEnd peer = server.accept();               // or TcpEnd::connect(port)
//   peer.send(handshake);
//
// One thread at a time uses a socket; port() may be asked from any.

#include "librats/core/address.h"
#include "librats/core/bytes.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/task.hpp>
#include <degitx/async/timeout.hpp>
#include <degitx/net/tcp.hpp>
#include <degitx/net/udp.hpp>

#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <utility>

namespace librats::test {

namespace net = degitx::net;
namespace async = degitx::async;

inline Address on_loopback(uint16_t port = 0) {
    return {.ip = IpAddress::v4(127, 0, 0, 1), .port = port};
}

class UdpEnd {
public:
    explicit UdpEnd(const Address& at = on_loopback())
        : socket_(net::UdpSocket::bind(*loop_, at).value()),
          address_(socket_.local_address().value()) {}

    // Where it is bound: to send to, unless that is the wildcard address.
    const Address& address() const { return address_; }
    uint16_t port() const { return address_.port; }

    bool send(ByteView datagram, const Address& to) {
        return socket_.try_send_to(datagram.as_bytes(), to).has_value();
    }

    // The next datagram, nullopt if none comes in time.
    std::optional<Bytes> try_receive(Address& from, std::chrono::milliseconds timeout = {}) {
        std::array<std::byte, 65536>& buffer = *buffer_;
        auto got = socket_.try_receive_from(buffer);
        if (got && !*got && timeout.count() > 0) {
            auto waited = async::sync_wait(
                *loop_, async::with_timeout(socket_.receive_from(buffer), timeout));
            if (waited) {
                got = std::optional(*waited);
            }
        }
        if (!got || !*got) {
            return std::nullopt;
        }
        from = (*got)->from;
        return to_uint8(std::span<const std::byte>(buffer).first((*got)->size)).to_bytes();
    }
    Bytes receive(Address& from, std::chrono::milliseconds timeout) {
        return try_receive(from, timeout).value_or(Bytes{});
    }

private:
    std::unique_ptr<async::EventLoop> loop_ = async::EventLoop::create().value();
    std::unique_ptr<std::array<std::byte, 65536>> buffer_ =
        std::make_unique<std::array<std::byte, 65536>>();
    net::UdpSocket socket_;
    Address address_;
};

class TcpEnd {
public:
    TcpEnd() = default;

    static TcpEnd connect(uint16_t port,
                          std::chrono::milliseconds timeout = std::chrono::seconds(5)) {
        std::shared_ptr<async::EventLoop> loop = async::EventLoop::create().value();
        auto socket = async::sync_wait(
            *loop, async::with_timeout(net::TcpSocket::connect(on_loopback(port)), timeout));
        EXPECT_TRUE(socket.has_value()) << "no connection to port " << port;
        return socket ? TcpEnd(std::move(loop), *std::move(socket)) : TcpEnd();
    }

    bool is_open() const { return socket_.is_open(); }

    bool send(ByteView data) {
        return async::sync_wait(*loop_, socket_.write_all(data.as_bytes())).has_value();
    }
    // What has arrived, or does within `timeout`. Empty: nothing, or the peer has closed.
    Bytes receive(std::chrono::milliseconds timeout = std::chrono::seconds(5)) {
        std::array<std::byte, 4096> buffer;
        const auto got =
            async::sync_wait(*loop_, async::with_timeout(socket_.read_some(buffer), timeout));
        if (!got) {
            return {};
        }
        return to_uint8(std::span<const std::byte>(buffer).first(*got)).to_bytes();
    }
    void close() { socket_.close(); }

private:
    friend class TcpServer;
    TcpEnd(std::shared_ptr<async::EventLoop> loop, net::TcpSocket socket)
        : loop_(std::move(loop)), socket_(std::move(socket)) {}

    std::shared_ptr<async::EventLoop> loop_;
    net::TcpSocket socket_;
};

class TcpServer {
public:
    TcpServer()
        : listener_(net::TcpListener::listen(*loop_, on_loopback()).value()),
          port_(listener_.local_address().value().port) {}

    uint16_t port() const { return port_; }

    // Not open if nobody connects in time.
    TcpEnd accept(std::chrono::milliseconds timeout = std::chrono::seconds(10)) {
        auto socket = async::sync_wait(*loop_, async::with_timeout(listener_.accept(), timeout));
        return socket ? TcpEnd(loop_, *std::move(socket)) : TcpEnd();
    }

private:
    std::shared_ptr<async::EventLoop> loop_ = async::EventLoop::create().value();
    net::TcpListener listener_;
    uint16_t port_;
};

} // namespace librats::test
