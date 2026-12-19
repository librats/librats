#include "librats/subsystems/reconnection.h"

#include "librats/core/log.h"
#include "librats/node/host_events.h"
#include "librats/node/node_context.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/offload.hpp>
#include <degitx/async/sleep.hpp>
#include <degitx/async/timeout.hpp>

#include <algorithm>
#include <cstdint>
#include <unordered_set>
#include <utility>

namespace librats {

namespace async = degitx::async;
using namespace std::chrono_literals;

namespace {

// Peers that go tend to go together: it looks once for them all.
constexpr auto kGather = 50ms;
constexpr auto kSaveGap = 1s;

// What the peer book reckons in: the time of day, which outlives a run.
std::uint64_t unix_seconds() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

std::uint64_t max_age(const ReconnectionService::Config& config) {
    return static_cast<std::uint64_t>(config.archive_max_age.count());
}

// Where a lost peer may be dialed: what it said it listens at, and the endpoint its packets came
// from. That is its NAT's mapping, and a dial there gets through as the peer's own comes the
// other way, as a punch does.
std::vector<Address> dialable(const PeerInfo& info) {
    std::vector<Address> addresses = info.addresses;
    if (info.endpoint && std::ranges::find(addresses, *info.endpoint) == addresses.end()) {
        addresses.push_back(*info.endpoint);
    }
    return addresses;
}

// The event outlives the task: it is a member of the service, which waits for its tasks.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-reference-coroutine-parameters): see above
async::Task<Status> wait_for(async::Event& event) {
    co_return co_await event.wait();
}

} // namespace

ReconnectionService::ReconnectionService() : ReconnectionService(Config()) {}

ReconnectionService::ReconnectionService(Config config)
    : config_(std::move(config)),
      book_(config_.store_path.empty() ? nullptr : std::make_unique<PeerBook>(config_.store_path)) {
    if (!book_) {
        return;
    }
    if (const Status loaded = book_->load(); !loaded) {
        // What is no peer book gives way to one. What could not be read may be one all the same.
        book_unreadable_ = loaded != Errc::parse_error;
        DEGITX_LOG_WARN(kLogReconnect, "Starting without the peer book{}: {}",
                        book_unreadable_ ? ", which is left as it is" : "",
                        loaded.error().message());
    }
    unsaved_ = book_->prune(unix_seconds(), max_age(config_), config_.archive_max) > 0;
}

ReconnectionService::~ReconnectionService() {
    save_book();
}

void ReconnectionService::attach(NodeContext& ctx) {
    network_ = &ctx.network;
    runtime_ = &ctx.runtime;
    network_->on_peer_connected([this](const Peer& peer) { on_connected(peer); });
    network_->on_peer_disconnected(
        [this](const PeerId& id, CloseReason reason) { on_disconnected(id, reason); });
    network_->on_dial_failed([this](const Address& address) { on_dial_failed(address); });
    ctx.events.on<NetworkChanged>([this](const NetworkChanged&) { on_network_changed(); });
}

Status ReconnectionService::start() {
    const std::vector<Address> best = known_peers(config_.startup_targets);
    const std::lock_guard lock(mutex_);
    for (const Address& address : best) {
        take(address);
    }
    tasks_ = std::make_unique<Tasks>(runtime_->loop());
    tasks_->spawn(keep_connected());
    if (book_) {
        tasks_->spawn(save_changes());
        if (unsaved_) {
            notify(save_);
        }
    }
    return {};
}

void ReconnectionService::stop() {
    std::unique_ptr<Tasks> tasks;
    {
        const std::lock_guard lock(mutex_);
        tasks = std::move(tasks_);
    }
    tasks.reset();
    {
        // What becomes of this run's peers and dials is not heard any more.
        const std::lock_guard lock(mutex_);
        known_.clear();
        for (auto& [address, target] : targets_) {
            target.dialing = false;
        }
    }
    save_book();
}

// ---- For the application ----

void ReconnectionService::add(const Address& address) {
    const std::lock_guard lock(mutex_);
    Target* const target = take(address);
    if (target == nullptr) {
        DEGITX_LOG_WARN(kLogReconnect, "There are {} addresses already: {} is not added",
                        config_.max_targets, address.to_string());
        return;
    }
    target->lost.reset(); // it stays, whatever becomes of that peer
    if (book_) {
        book_->note_seen(address, unix_seconds());
        book_changed();
    }
    notify(changed_);
}

void ReconnectionService::remove(const Address& address) {
    const std::lock_guard lock(mutex_);
    if (targets_.erase(address) > 0) {
        DEGITX_LOG_DEBUG(kLogReconnect, "Stopped reconnecting to {}", address.to_string());
    }
    if (book_ && book_->remove(address)) {
        book_changed();
    }
}

size_t ReconnectionService::target_count() const {
    const std::lock_guard lock(mutex_);
    return targets_.size();
}

std::vector<Address> ReconnectionService::known_peers(size_t n) const {
    return book_ ? book_->best(n, unix_seconds(), max_age(config_)) : std::vector<Address>();
}

std::vector<PeerId> ReconnectionService::lost_peers() const {
    const std::lock_guard lock(mutex_);
    std::vector<PeerId> peers;
    peers.reserve(lost_.size());
    for (const auto& [id, until] : lost_) {
        peers.push_back(id);
    }
    return peers;
}

void ReconnectionService::on_given_up(std::function<void(const PeerId&)> handler) {
    given_up_ = std::move(handler);
}

// ---- What the node tells ----

void ReconnectionService::on_connected(const Peer& peer) {
    const auto info = peer.info();
    if (!info) {
        return; // gone already
    }
    const std::lock_guard lock(mutex_);
    if (config_.lost_for > 0ms) {
        known_[peer.id()] = dialable(*info);
        forget_lost(peer.id());
    }
    // Where we dialed it. If it dialed us there is no address yet: what it listens at it tells
    // later, and look() finds it.
    for (const Address& address : info->addresses) {
        const auto it = targets_.find(address);
        Target* target = it == targets_.end() ? nullptr : &it->second;
        if (target == nullptr && !config_.persist_discovered) {
            continue;
        }
        if (target == nullptr) {
            target = take(address);
        }
        if (target != nullptr) {
            // Not left to look(): the peer may be gone again before that.
            target->dialing = false;
            target->attempts = 0;
        }
        if (book_) {
            book_->note_connected(address, peer.id(), unix_seconds());
            book_changed();
        }
    }
}

void ReconnectionService::on_disconnected(const PeerId& id, CloseReason reason) {
    const std::lock_guard lock(mutex_);
    if (const auto known = known_.extract(id); known && lost(reason)) {
        lost_[id] = now() + config_.lost_for;
        for (const Address& address : known.mapped()) {
            if (targets_.contains(address)) {
                continue; // to be dialed anyhow
            }
            if (Target* const target = take(address)) {
                target->lost = id;
            }
        }
    }
    notify(changed_);
}

void ReconnectionService::on_dial_failed(const Address& address) {
    const std::lock_guard lock(mutex_);
    if (const auto it = targets_.find(address); it != targets_.end()) {
        it->second.dialing = false;
    }
}

void ReconnectionService::on_network_changed() {
    const std::lock_guard lock(mutex_);
    for (auto& [address, target] : targets_) {
        if (target.lost) {
            target = Target{.dialed_at = {}, .dialing = false, .attempts = 0, .lost = target.lost};
        }
    }
    notify(changed_);
}

// ---- Dialing ----

async::Task<void> ReconnectionService::keep_connected() {
    Status waited;
    while (waited != Errc::cancelled) {
        changed_.reset(); // before it looks, so as not to miss what comes meanwhile
        look();
        waited = co_await async::with_timeout(wait_for(changed_), config_.tick);
        if (waited) {
            waited = co_await async::sleep_for(kGather);
        }
    }
}

// Dials what is not connected and due.
void ReconnectionService::look() {
    // By address and not by connection: a peer may have dialed us, or be connected at an address
    // of its own that is not the one we dialed.
    const std::vector<PeerInfo> peers = network_->peers();
    std::unordered_set<Address> connected;
    for (const PeerInfo& peer : peers) {
        connected.insert(peer.addresses.begin(), peer.addresses.end());
    }

    std::vector<Address> seen;
    std::vector<Address> to_dial;
    std::vector<Address> given_up;
    std::vector<PeerId> lost_for_good;
    {
        const std::lock_guard lock(mutex_);
        const Clock::time_point now = this->now();
        // Peers tell more of their addresses after they connected, and may move. One that is not
        // known here any more has gone since `peers` was asked for.
        for (const PeerInfo& peer : peers) {
            if (const auto known = known_.find(peer.id); known != known_.end()) {
                known->second = dialable(peer);
            }
        }
        for (const auto& [id, until] : lost_) {
            if (now >= until) {
                lost_for_good.push_back(id);
            }
        }
        for (const PeerId& id : lost_for_good) {
            forget_lost(id);
        }
        for (auto it = targets_.begin(); it != targets_.end();) {
            auto& [address, target] = *it;
            if (connected.contains(address)) {
                target.dialing = false;
                target.attempts = 0;
                seen.push_back(address);
            } else if (is_due(target, now)) {
                // A lost peer has until lost_for, however many dials that takes.
                if (!target.lost && config_.max_attempts > 0 &&
                    std::cmp_greater_equal(target.attempts, config_.max_attempts)) {
                    given_up.push_back(address);
                    it = targets_.erase(it);
                    continue;
                }
                to_dial.push_back(address);
                target.dialed_at = now;
                target.dialing = true;
                ++target.attempts;
            }
            ++it;
        }
        if (book_) {
            for (const Address& address : seen) {
                book_->note_seen(address, unix_seconds()); // not worth a write of its own
            }
            for (const Address& address : given_up) {
                book_->note_failure(address, unix_seconds());
                book_changed();
            }
        }
    }

    for (const Address& address : given_up) {
        DEGITX_LOG_DEBUG(kLogReconnect, "Giving up on {} after {} attempts", address.to_string(),
                         config_.max_attempts);
    }
    for (const PeerId& id : lost_for_good) {
        DEGITX_LOG_INFO(kLogReconnect, "Peer {} lost and not back: given up on", id.short_hex());
        if (given_up_) {
            given_up_(id);
        }
    }
    for (const Address& address : to_dial) {
        DEGITX_LOG_DEBUG(kLogReconnect, "Dialing {}", address.to_string());
        network_->connect(address);
    }
}

bool ReconnectionService::is_due(const Target& target, Clock::time_point now) const {
    if (!target.dialed_at) {
        return true;
    }
    // Also after a dial that worked: a peer that lets us in only to close is not dialed without
    // end.
    std::chrono::milliseconds pause = config_.base_backoff;
    for (int i = 1; i < target.attempts && pause < config_.max_backoff; ++i) {
        pause *= 2;
    }
    pause = (std::min)(pause, config_.max_backoff);
    if (target.dialing) {
        pause = (std::max)(pause, config_.dial_timeout);
    }
    return now >= *target.dialed_at + pause;
}

// The loop's, which a test can set.
ReconnectionService::Clock::time_point ReconnectionService::now() const {
    return runtime_->loop().clock().now();
}

// ---- The peer book ----

async::Task<void> ReconnectionService::save_changes() {
    while (co_await save_.wait()) {
        save_.reset();
        const Clock::time_point began = Clock::now();
        co_await async::offload(runtime_->pool(), [this] { save_book(); });
        // Each save writes all of it.
        const Clock::duration took = Clock::now() - began;
        if (!co_await async::sleep_for((std::max<Clock::duration>)(kSaveGap, 10 * took))) {
            co_return;
        }
    }
}

void ReconnectionService::save_book() {
    {
        const std::lock_guard lock(mutex_);
        if (!std::exchange(unsaved_, false) || book_unreadable_) {
            return;
        }
    }
    book_->prune(unix_seconds(), max_age(config_), config_.archive_max);
    if (const Status saved = book_->save(); !saved) {
        DEGITX_LOG_WARN(kLogReconnect, "{}", saved.error().message());
        const std::lock_guard lock(mutex_);
        unsaved_ = true;
    }
}

// ---- With mutex_ held ----

// The target with this address, a new one if need be; null if there are too many.
ReconnectionService::Target* ReconnectionService::take(const Address& address) {
    const auto it = targets_.find(address);
    if (it != targets_.end()) {
        return &it->second;
    }
    return targets_.size() < config_.max_targets ? &targets_[address] : nullptr;
}

// The peer is back, or will not be.
void ReconnectionService::forget_lost(const PeerId& id) {
    if (lost_.erase(id) > 0) {
        std::erase_if(targets_, [&](const auto& target) { return target.second.lost == id; });
    }
}

void ReconnectionService::book_changed() {
    unsaved_ = true;
    notify(save_);
}

void ReconnectionService::notify(async::Event& event) {
    if (tasks_) {
        runtime_->loop().post([&event] { event.set(); });
    }
}

} // namespace librats
