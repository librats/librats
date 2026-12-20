#pragma once

// ReconnectionService: keeps the node connected to a set of addresses, dialing them again, less
// and less often, for as long as they are not.
//
//   auto* reconnect = node.add_subsystem(std::make_unique<ReconnectionService>(
//       ReconnectionService::Config{.store_path = "peers.json"}));
//   reconnect->add(address);
//
// The addresses are those add() was given, those at which the node connected to a peer for whatever
// reason (persist_discovered) and, at start, the best of the peer book. One is left alone while a
// peer that can be dialed at it is connected, whoever dialed whom. It goes with remove(), or after
// max_attempts dials in a row that came to nothing.
//
// Lost peers (Config::lost_for). A connection that neither side closed, whose peer went quiet or
// stopped answering, was not meant to end. Such a peer is dialed at every address it was last
// known at, and at the endpoint its packets came from, until it is connected again over any route
// (it may be the one to dial: both sides of a lost link try) or lost_for has passed. Where this
// host's network changes, those dials start over at once: what was tried before went out on the
// network that went. A peer that left, because it closed or this node did, is not dialed.
//
// The peer book (Config::store_path) is the file with every peer there was a connection to, which
// the next run begins with. It is written within a second or so of a change, and at stop().
//
// All this runs on the node's control loop, but for the file, which is written on its pool.

#include "librats/core/address.h"
#include "librats/node/peer_network.h"
#include "librats/node/tasks.h"
#include "librats/peer/peer.h"
#include "librats/peer/peer_book.h"
#include "librats/peer/peer_id.h"
#include "librats/util/rats_export.h"

#include <degitx/async/sync.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace librats {

class Runtime;

class RATS_API ReconnectionService final : public Subsystem {
public:
    struct Config {
        std::string store_path;         // of the peer book; empty: it is not written
        bool persist_discovered = true; // also keep connected to every peer the node dialed
        std::size_t max_targets = 1024; // addresses being kept connected to
        std::size_t max_attempts = 0;   // in a row that fail, before an address is dropped; 0: any
        std::size_t startup_targets = 32; // taken from the peer book at start
        std::size_t archive_max = 4096;   // addresses in the peer book
        std::chrono::seconds archive_max_age{std::chrono::hours(24 * 30)}; // without a sign of it
        std::chrono::milliseconds base_backoff{1000}; // between two dials; doubles each time
        std::chrono::milliseconds max_backoff{60000};
        std::chrono::milliseconds tick{1000};          // how often it looks what is to be dialed
        std::chrono::milliseconds dial_timeout{15000}; // for a dial nothing is heard of
        std::chrono::milliseconds lost_for{0};         // see above; 0: lost peers are not dialed
    };

    // Whether a connection that closed for `reason` was lost rather than ended.
    static bool lost(CloseReason reason) noexcept {
        return reason == CloseReason::IdleTimeout || reason == CloseReason::PeerReset;
    }

    ReconnectionService();
    explicit ReconnectionService(Config config);
    ~ReconnectionService() override;

    ReconnectionService(const ReconnectionService&) = delete;
    ReconnectionService& operator=(const ReconnectionService&) = delete;
    ReconnectionService(ReconnectionService&&) = delete;
    ReconnectionService& operator=(ReconnectionService&&) = delete;

    // All that follows: any thread, and before the node starts too.

    void add(const Address& address);
    // Also from the peer book. The peer stays connected if it is, and with persist_discovered the
    // next connection to it adds it again.
    void remove(const Address& address);
    size_t target_count() const;

    // Up to `n` addresses from the peer book, the most promising first: for an application that
    // has too few peers.
    std::vector<Address> known_peers(size_t n) const;

    // The lost peers that are being dialed.
    std::vector<PeerId> lost_peers() const;

    // Called for a lost peer that was not back within lost_for, on a network thread, so it must
    // not block. Set it before the node starts.
    void on_given_up(std::function<void(const PeerId&)> handler);

    void attach(NodeContext& ctx) override;
    Status start() override;
    void stop() override;

private:
    using Clock = std::chrono::steady_clock;

    struct Target {
        std::optional<Clock::time_point> dialed_at;
        bool dialing = false;       // what came of it is not known yet
        int attempts = 0;           // since it was last connected
        std::optional<PeerId> lost; // whose address this is, while it is only there for that peer
    };

    // Until cancelled.
    degitx::async::Task<void> keep_connected();
    degitx::async::Task<void> save_changes();

    void look();
    void save_book();

    void on_connected(const Peer& peer);
    void on_disconnected(const PeerId& id, CloseReason reason);
    void on_dial_failed(const Address& address);
    void on_network_changed();

    [[nodiscard]] Clock::time_point now() const;
    [[nodiscard]] bool is_due(const Target& target, Clock::time_point now) const;

    // With mutex_ held.
    Target* take(const Address& address);
    void forget_lost(const PeerId& id);
    void book_changed();
    void notify(degitx::async::Event& event);

    const Config config_;
    std::function<void(const PeerId&)> given_up_;
    PeerNetwork* network_ = nullptr;
    Runtime* runtime_ = nullptr;

    const std::unique_ptr<PeerBook> book_; // locks for itself; null without a store_path
    bool book_unreadable_ = false;         // so it is not written either

    // All that follows, but for the events. Not held in a call to the network or the application.
    mutable std::mutex mutex_;
    std::unordered_map<Address, Target> targets_;
    // With lost_for: where each connected peer can be dialed, and until when each lost one is.
    std::unordered_map<PeerId, std::vector<Address>, PeerId::Hash> known_;
    std::unordered_map<PeerId, Clock::time_point, PeerId::Hash> lost_;
    bool unsaved_ = false; // the file does not have all of the book

    // The control loop's.
    degitx::async::Event changed_; // there may be something to dial
    degitx::async::Event save_;

    std::unique_ptr<Tasks> tasks_; // while running; guarded by mutex_
};

} // namespace librats
