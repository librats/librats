#include "librats/subsystems/ping_service.h"

#include "librats/node/node_context.h"

#include <degitx/async/sleep.hpp>
#include <degitx/core/byte_io.hpp>

#include <algorithm>
#include <array>
#include <cstdint>

namespace librats {

namespace {

using Clock = std::chrono::steady_clock;

constexpr std::uint8_t kPing = 0;
constexpr std::uint8_t kPong = 1;

using Probe = std::array<std::uint8_t, 1 + 8>; // tag, token

} // namespace

PingService::PingService(std::chrono::milliseconds interval) : interval_(interval) {}

PingService::~PingService() = default;

void PingService::attach(NodeContext& ctx) {
    network_ = &ctx.network;
    runtime_ = &ctx.runtime;
    network_->on(MessageType::Ping,
                 [this](const Peer& peer, ByteView payload) { handle(peer, payload); });
    network_->on_peer_disconnected([this](const PeerId& id, CloseReason) {
        const std::lock_guard lock(mutex_);
        rtt_.erase(id);
    });
}

Status PingService::start() {
    tasks_.emplace(runtime_->loop());
    tasks_->spawn(ping_peers());
    return {};
}

void PingService::stop() {
    tasks_.reset();
    const std::lock_guard lock(mutex_);
    rtt_.clear();
}

degitx::async::Task<void> PingService::ping_peers() {
    while (co_await degitx::async::sleep_for(interval_)) {
        // The token is the time it was sent at: nothing to remember until the pong.
        Probe ping{kPing};
        degitx::write_be<std::int64_t>(&ping[1], Clock::now().time_since_epoch().count());
        network_->broadcast(MessageType::Ping, ByteView(ping.data(), ping.size()));
    }
}

void PingService::handle(const Peer& peer, ByteView payload) {
    Probe probe{};
    if (payload.size() != probe.size()) {
        return;
    }
    std::ranges::copy(payload, probe.begin());

    if (probe[0] == kPing) {
        probe[0] = kPong;
        network_->send(peer.id(), MessageType::Ping, ByteView(probe.data(), probe.size()));
        return;
    }
    if (probe[0] == kPong) {
        const Clock::duration sent{degitx::read_be<std::int64_t>(&probe[1])};
        const Clock::duration now = Clock::now().time_since_epoch();
        if (sent < Clock::duration::zero() || sent > now) {
            return; // no token of ours
        }
        const std::lock_guard lock(mutex_);
        rtt_[peer.id()] = std::chrono::duration_cast<std::chrono::milliseconds>(now - sent);
    }
}

std::optional<std::chrono::milliseconds> PingService::last_rtt(const PeerId& id) const {
    const std::lock_guard lock(mutex_);
    const auto it = rtt_.find(id);
    if (it == rtt_.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::size_t PingService::alive_peer_count() const {
    const std::lock_guard lock(mutex_);
    return rtt_.size();
}

} // namespace librats
