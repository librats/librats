#pragma once

// ReactorPool: the node's reactors, with the connections spread over them.
//
// A connection stays on the reactor it was given to, and a payload for many is shared between them,
// so more reactors are more cores at work without locks. The listeners belong to the first one. One
// shared UDP socket means one mux, so every datagram connection is the first one's too: adding
// reactors spreads TCP.

#include "librats/transport/reactor.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace librats {

class ReactorPool {
public:
    ReactorPool(size_t count, ConnectionDelegate& delegate, SecurityProvider& security) {
        for (size_t i = 0; i < count || i == 0; ++i) {
            reactors_.push_back(
                std::make_unique<Reactor>(static_cast<uint8_t>(i), delegate, security));
        }
    }

    // As Reactor's. A start() that fails may have started some of them: stop() them all.
    [[nodiscard]] Status open() {
        for (const auto& reactor : reactors_) {
            if (Status opened = reactor->open(); !opened) {
                return opened;
            }
        }
        return {};
    }
    [[nodiscard]] Status start(degitx::async::ThreadPool* resolver = nullptr) {
        for (const auto& reactor : reactors_) {
            if (Status started = reactor->start(resolver); !started) {
                return started;
            }
        }
        return {};
    }
    void stop() {
        for (const auto& reactor : reactors_) {
            reactor->stop();
        }
    }

    // The one with the listeners and the datagram connections.
    [[nodiscard]] Reactor& first() noexcept { return *reactors_.front(); }
    [[nodiscard]] Reactor& by_index(uint8_t index) noexcept { return *reactors_[index]; }
    [[nodiscard]] size_t size() const noexcept { return reactors_.size(); }
    [[nodiscard]] bool has_udp() const noexcept { return reactors_.front()->has_udp(); }

    // The reactor for a new outbound connection.
    [[nodiscard]] Reactor& pick(TransportKind kind = TransportKind::Tcp) noexcept {
        if (kind == TransportKind::Udp) {
            return first();
        }
        return *reactors_[next_.fetch_add(1, std::memory_order_relaxed) % reactors_.size()];
    }

    template <class F>
    void for_each(const F& fn) {
        for (const auto& reactor : reactors_) {
            fn(*reactor);
        }
    }

    [[nodiscard]] size_t connection_count() const noexcept {
        size_t total = 0;
        for (const auto& reactor : reactors_) {
            total += reactor->connection_count();
        }
        return total;
    }

private:
    std::vector<std::unique_ptr<Reactor>> reactors_;
    std::atomic<size_t> next_{0};
};

} // namespace librats
