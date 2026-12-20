#pragma once

/**
 * @file udp_forwarder.h
 * @brief A path between two nodes on loopback that can be cut, or moved: a UDP
 *        forwarder.
 *
 * What comes to its port goes on to `to` from a socket of its own, and what comes
 * back there goes to whoever last sent to its port. So the far end sees whoever
 * dialed through it at the forwarder's back socket — and, after move(), at
 * another one: the dialer's NAT giving it a new address. Cut, nothing passes in
 * that direction, with neither end told: a network gone, or one that lets through
 * only what goes one way.
 */

#include "librats/core/address.h"
#include "test_sockets.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace librats_test {

class UdpForwarder {
public:
    explicit UdpForwarder(uint16_t to)
        : to_(librats::test::on_loopback(to)), thread_([this] { run(); }) {}
    ~UdpForwarder() {
        running_ = false;
        thread_.join();
    }
    UdpForwarder(const UdpForwarder&) = delete;
    UdpForwarder& operator=(const UdpForwarder&) = delete;

    /// Where to dial through it.
    uint16_t port() const { return front_.port(); }
    /// Where the far end sees whoever dialed through it.
    librats::Address seen_at() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return back_->address();
    }

    /// Go on from another port: the far end hears the dialer from somewhere new.
    void move() {
        std::lock_guard<std::mutex> lock(mutex_);
        back_ = std::make_unique<librats::test::UdpEnd>();
    }
    /// Nothing passes on toward `to` / back from it.
    std::atomic<bool> drop_out{false};
    std::atomic<bool> drop_back{false};
    void cut() { drop_out = drop_back = true; }

private:
    void run() {
        librats::Address client, from;
        while (running_) {
            bool busy = false;
            while (const auto out = front_.try_receive(from)) {
                busy = true;
                client = from;
                if (drop_out) continue;
                std::lock_guard<std::mutex> lock(mutex_);
                back_->send(*out, to_);
            }
            {
                std::lock_guard<std::mutex> lock(mutex_);
                while (const auto back = back_->try_receive(from)) {
                    busy = true;
                    if (!drop_back && client.port != 0) front_.send(*back, client);
                }
            }
            if (!busy) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    const librats::Address                 to_;
    librats::test::UdpEnd                  front_;
    mutable std::mutex                     mutex_;  ///< back_, which move() replaces
    std::unique_ptr<librats::test::UdpEnd> back_ = std::make_unique<librats::test::UdpEnd>();
    std::atomic<bool>                      running_{true};
    std::thread                            thread_;
};

} // namespace librats_test
