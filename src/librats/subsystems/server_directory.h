#pragma once

/**
 * @file server_directory.h
 * @brief What the servers of one network tell each other: who is registered
 *        with which of them, under what key.
 *
 * Rendezvous' own, apart from it so that it can be read, and tested, without a
 * network: no threads, no lock, no sending. Rendezvous holds it under its mutex,
 * hands it what other servers said and sends what it says is to be told.
 *
 * Two halves:
 *
 *   - heard: each server's records, (key, peer) → where the peer is dialed. A
 *     server speaks only for the peers connected to it, so its records replace
 *     nobody else's, and a peer at two servers has one of each. All of a
 *     server's are told as it connects, from a `first` batch to a `last`: those
 *     it no longer has are dropped at the last, not at the first, so that a link
 *     that broke for a moment takes nobody offline. A server lost keeps its
 *     records until expire().
 *
 *   - to tell: for each server that follows this one, which (key, peer) pairs it
 *     has not been told the present state of. A set, not a log: a pair that
 *     changed ten times while the link was full is told once, as it is when it
 *     is told.
 */

#include "librats/core/address.h"
#include "librats/peer/peer_id.h"
#include "librats/util/rats_export.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <unordered_map>
#include <utility>
#include <vector>

namespace librats {

class RATS_API ServerDirectory {
public:
    using Clock = std::chrono::steady_clock;
    using Key   = std::array<uint8_t, 32>;  ///< Rendezvous::Key

    enum class What : uint8_t {
        Gone       = 0,
        Registered = 1,
        Moved      = 2,  ///< registered, and at another address than before
    };

    /// One record as a server tells it. No endpoints where it is gone.
    struct Entry {
        What                 what = What::Gone;
        Key                  key{};
        PeerId               peer;
        std::vector<Address> endpoints;
    };

    /// A peer under a key, over every server that told of it.
    struct Known {
        PeerId               id;
        std::vector<Address> endpoints;
        std::vector<PeerId>  servers;
    };

    /// What became of a peer under a key by what was heard.
    struct News {
        What   what = What::Gone;  ///< Registered: no server had told of it there
        Key    key{};
        PeerId peer;
    };

    /// `most`: the records kept of one server; past them it is not heard.
    explicit ServerDirectory(size_t most) : most_(most) {}

    // ── Heard ───────────────────────────────────────────────────────────────

    /// A batch `server` told: the `first` of all it has, the `last` of them, or
    /// changes since (neither).
    std::vector<News> hear(const PeerId& server, bool first, bool last, std::vector<Entry> entries);
    /// The link to `server` is gone: its records stand until expire(), or until
    /// it has told all it has anew.
    void lost(const PeerId& server, Clock::time_point now);
    /// The records of servers lost before `before` are dropped.
    std::vector<News> expire(Clock::time_point before);
    /// `server` is no longer of the network: its records are dropped at once.
    std::vector<News> forget(const PeerId& server);

    /// Every peer told of under `key`.
    std::vector<Known> under(const Key& key) const;
    /// How many of them `counts` is true of.
    size_t count(const Key& key, const std::function<bool(const PeerId&)>& counts) const;
    /// The servers that told of `peer` under `key`.
    std::vector<PeerId> servers_of(const Key& key, const PeerId& peer) const;
    /// Records kept, over every server.
    size_t size() const noexcept { return size_; }
    /// Registrations told and not kept, their server's `most` being reached, so
    /// far: each counted again as that server tells all it has anew.
    uint64_t refused() const noexcept { return refused_; }
    /// The peers told of under `least` keys or more. Looks at every record: for
    /// a report now and then, not for each request.
    std::vector<PeerId> peers(size_t least) const;

    // ── To tell ─────────────────────────────────────────────────────────────

    /// `server` is to be told all of `registered`, then each change.
    void follow(const PeerId& server, const std::vector<std::pair<Key, PeerId>>& registered);
    void unfollow(const PeerId& server) { following_.erase(server); }
    /// `peer`, connected here, was registered under `key`, taken back, or moved.
    void changed(const Key& key, const PeerId& peer, bool moved = false);

    struct Batch {
        bool first = false;
        bool last  = false;
        /// (key, peer), and whether it moved. Whether it is registered is for
        /// the caller to say, as it is now.
        std::vector<std::pair<std::pair<Key, PeerId>, bool>> pairs;
    };
    /// The next `most` pairs to tell `server`; nullopt: it knows all there is.
    std::optional<Batch> next(const PeerId& server, size_t most);
    std::vector<PeerId> followers() const;

    void clear();

private:
    /// A peer under a key as one server told it.
    struct Held {
        PeerId               server;
        std::vector<Address> endpoints;
        uint32_t             telling = 0;  ///< Server::telling when last told
    };
    struct Server {
        /// Counts the times it told all it has: a record of an earlier one is
        /// gone by the end of this.
        uint32_t                         telling = 0;
        size_t                           records = 0;
        std::optional<Clock::time_point> lost;
    };
    struct Following {
        std::map<std::pair<Key, PeerId>, bool> pairs;  ///< and whether it moved
        bool first = true;
        bool last  = true;
    };
    using Peers = std::unordered_map<PeerId, std::vector<Held>, PeerId::Hash>;

    std::vector<News> drop(const std::function<bool(const Held&)>& gone);

    const size_t                                         most_;
    size_t                                               size_ = 0;
    uint64_t                                             refused_ = 0;
    std::map<Key, Peers>                                 heard_;
    std::unordered_map<PeerId, Server, PeerId::Hash>     servers_;
    std::unordered_map<PeerId, Following, PeerId::Hash>  following_;
};

} // namespace librats
