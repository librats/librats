#pragma once

/**
 * @file reconnection.h
 * @brief Keeps connections to a set of peer addresses alive with backoff.
 *
 * A Subsystem that remembers peer addresses (optionally persisted via PeerBook)
 * and re-dials them when they drop, using exponential backoff. Built only on
 * PeerNetwork: it dials via connect() and, each tick, reconciles its targets
 * against the set of currently-connected peers (PeerNetwork::peers(), whose
 * addresses include the dialable endpoints learned via identify). A target whose
 * address is served by a live peer — over ANY route, inbound or outbound — is
 * left alone; only the rest are dialed. Reconciling against this snapshot, rather
 * than trusting a flag toggled on the connect event, is what stops us from
 * endlessly re-dialing a peer already connected over a link we did not initiate
 * (an inbound link, or a cross-connect the directory resolved to the other side).
 *
 * A target is dropped when the app calls remove(), or — if Config::max_attempts
 * is set — after that many consecutive failed dials without ever connecting (it
 * "gives up", freeing memory and pruning the store). A successful connection
 * resets the attempt counter, so only persistently-dead addresses are reaped.
 *
 * Lost peers (Config::lost_for): a connection closed by neither side — the peer
 * went quiet past the transport's idle deadline, or stopped answering — was not
 * ended, so its peer is dialed again, at the addresses it was last known at and
 * the endpoint its packets came from, for lost_for, until it is connected again
 * over any route (it may be the one to dial: both sides of a lost link try) or
 * given up on (on_given_up()). Where the host's network changes those dials
 * start over at once: what was tried before went out on the network that went.
 * A peer that left — it closed, or this node did — is not dialed again.
 */

#include "librats/util/rats_export.h"
#include "librats/node/peer_network.h"
#include "librats/peer/peer.h"
#include "librats/core/address.h"
#include "librats/peer/peer_id.h"
#include "librats/peer/peer_book.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <optional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

namespace librats {

class RATS_API ReconnectionService final : public Subsystem {
public:
    struct Config {
        std::string               store_path = "";          ///< persist the peer book here (empty = memory only)
        bool                      persist_discovered = true; ///< remember dialed peers automatically
        size_t                    max_targets = 1024;        ///< cap on ACTIVE re-dial targets (bounds memory + dial fan-out)
        size_t                    max_attempts = 0;          ///< give up actively dialing a target after this many consecutive failures; 0 = retry forever
        size_t                    startup_targets = 32;      ///< on start, actively re-dial this many best peers from the book
        size_t                    archive_max = 4096;        ///< cap on the persistent peer book (history of everyone we met)
        std::chrono::seconds      archive_max_age{std::chrono::hours(24 * 30)};  ///< forget peers unseen this long (30 days)
        std::chrono::milliseconds base_backoff{1000};
        std::chrono::milliseconds max_backoff{60000};
        std::chrono::milliseconds tick{1000};
        std::chrono::milliseconds dial_timeout{15000};  ///< assume an in-flight dial is dead after this if no connect/fail event arrives (backstop only)
        std::chrono::milliseconds lost_for{0};          ///< dial a lost peer again for this long (see above); 0 = never
    };

    /// Whether a connection that closed for `reason` was lost rather than ended:
    /// neither side closed it — the peer went quiet past the idle deadline or
    /// stopped answering.
    static bool lost(CloseReason reason) noexcept {
        return reason == CloseReason::IdleTimeout || reason == CloseReason::PeerReset;
    }

    ReconnectionService();
    explicit ReconnectionService(Config config);
    ~ReconnectionService() override;

    /// Register an address to keep connected. Persists it if a store is configured.
    void add(const Address& address);

    /// Stop reconnecting to an address: drops it as a target and from the store.
    /// Use when the application intentionally parts with a peer and does not want
    /// it re-dialed. (A later fresh connection to it may re-learn it if
    /// persist_discovered is on.)
    void remove(const Address& address);

    size_t target_count() const;

    /// The passive reserve pool: up to n best-known peer addresses from the book
    /// (history of everyone we have connected to), most promising first. Not dialed
    /// automatically beyond the startup seed — exposed for the app / discovery to
    /// use as a bootstrap source when peer count is low.
    std::vector<Address> known_peers(size_t n) const;

    /// The peers lost and being dialed again (Config::lost_for), until each is
    /// back or given up on.
    std::vector<PeerId> lost_peers() const;

    /// Called for a lost peer not back within Config::lost_for, on the service's
    /// thread. Set before start().
    void on_given_up(std::function<void(const PeerId&)> handler);

    void attach(NodeContext& ctx) override;
    Status start() override;
    void stop() override;

private:
    struct Target {
        Address                               address;
        bool                                  dialing = false;  ///< a connect() is in flight; don't pile on a duplicate
        int                                   attempts = 0;     ///< failed dials since the target was last seen connected
        std::chrono::steady_clock::time_point next_attempt;     ///< earliest time to (re)dial
        std::chrono::steady_clock::time_point dial_deadline;    ///< backstop: give up waiting on the in-flight dial after this
        std::optional<PeerId>                 lost;             ///< a lost peer's, dropped with it, not the app's

        /// Record that this target is connected as of `now`: no dial is in flight
        /// any more and the failure streak resets, so a later drop re-dials at once
        /// (an address that just worked earns no backoff penalty). Used by BOTH the
        /// loop's live-snapshot reconciliation and the on_connected event, so the
        /// two paths that clear an in-flight dial can never drift apart.
        void mark_connected(std::chrono::steady_clock::time_point now) {
            dialing      = false;
            attempts     = 0;
            next_attempt = now;
        }
    };

    /// A peer lost, and until when it is dialed again.
    struct Lost {
        std::chrono::steady_clock::time_point until;
    };

    void on_connected(const Peer& peer);
    void on_disconnected(const PeerId& id, CloseReason reason);
    void on_network_changed();
    /// Under mutex_: `id` is back or given up on.
    void forget_lost(const PeerId& id);
    void on_dial_failed(const Address& address);
    void save_book();  ///< book_->save(), a failure logged
    void loop();
    std::chrono::milliseconds backoff_for(int attempts) const;

    Config                      config_;
    PeerNetwork*                network_ = nullptr;
    // Built once in the constructor (when store_path is set) and never reassigned,
    // so the pointer is safe to read from any thread; PeerBook is itself internally
    // synchronized. (Creating it in start() raced reads from on_connected, which can
    // fire on a reactor thread before this subsystem's start() returns.)
    std::unique_ptr<PeerBook>   book_;

    std::thread             thread_;
    std::atomic<bool>       running_{false};
    std::mutex              wait_mutex_;
    std::condition_variable wake_;

    mutable std::mutex                       mutex_;
    std::unordered_map<Address, Target>      targets_;  ///< keyed by where the peer is dialed
    /// Where each connected peer can be dialed, as last seen: what a lost one is
    /// dialed at. Only with lost_for.
    std::unordered_map<PeerId, std::vector<Address>, PeerId::Hash> known_;
    std::unordered_map<PeerId, Lost, PeerId::Hash>                 lost_;
    std::function<void(const PeerId&)>                             given_up_;
};

} // namespace librats
