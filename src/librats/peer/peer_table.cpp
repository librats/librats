#include "librats/peer/peer_table.h"

#include <algorithm> // std::ranges::find, std::ranges::all_of
#include <mutex>     // std::unique_lock (shared_lock comes from <shared_mutex>)

namespace librats {

namespace {

/// How much a transport is worth when two connections to the same peer have to be
/// ranked. Both ends see the same pair of transports and apply the same order, so
/// they converge on the same survivor without exchanging a word.
///
///   Udp   — one socket, one NAT mapping, a source port that can be dialed back
///           (see dialer.h). The best link there is.
///   Tcp   — a direct link all the same, just a less useful one to a NAT.
///   Relay — not a direct link at all: every byte costs a third node bandwidth and
///           a round trip. Ranked last here for completeness; in practice a relayed
///           link is settled before this by the rule in add(), which lets ANY direct
///           link beat it regardless of role.
int transport_rank(TransportKind t) noexcept {
    switch (t) {
    case TransportKind::Udp:
        return 2;
    case TransportKind::Tcp:
        return 1;
    case TransportKind::Relay:
        return 0;
    }
    return 0;
}

} // namespace

bool PeerTable::prevails(const PeerInfo& newcomer, const PeerInfo& held, bool prefer_outbound) {
    const bool held_relayed = held.transport == TransportKind::Relay;
    const bool new_relayed = newcomer.transport == TransportKind::Relay;
    if (held_relayed != new_relayed) {
        return !new_relayed;
    }
    if (held.direction != newcomer.direction) {
        const ConnRole survivor = prefer_outbound ? ConnRole::Outbound : ConnRole::Inbound;
        return newcomer.direction == survivor;
    }
    if (held.transport != newcomer.transport) {
        return transport_rank(newcomer.transport) > transport_rank(held.transport);
    }
    return true;
}

PeerTable::AddOutcome PeerTable::add(const PeerInfo& info, PeerRoute route, bool prefer_outbound) {
    const std::unique_lock lock(mutex_);
    auto [it, inserted] = peers_.try_emplace(info.id, Entry{.info = info, .route = route});
    if (inserted) {
        count_.fetch_add(1, std::memory_order_relaxed);
        return {.result = AddResult::NewPeer, .close = std::nullopt};
    }

    Entry& cur = it->second;
    if (cur.route == route) { // same connection re-registering: refresh only
        cur.info = info;
        return {.result = AddResult::Updated, .close = std::nullopt};
    }

    // A different connection already serves this peer, and exactly one may survive.
    // Both ends resolve the same pair, so every rule here must read something that
    // looks identical from either side. Timing does not qualify — "whichever arrived
    // first" gets a different answer at each end, and two ends that each keep the
    // link the other just dropped are left with no link at all.
    //
    //   one relayed, one not ⇒ not a race at all but an upgrade (or a late relay
    //                        arriving under a direct link): the direct one wins,
    //                        whatever the roles. Ranked FIRST, ahead of the role
    //                        rule, because a relayed link that won on role would
    //                        keep costing a third node bandwidth for the life of a
    //                        peer we can reach ourselves. Both ends see the same
    //                        pair of transports, so both reach this same verdict.
    //   opposite roles     ⇒ cross-connect: keep the link started by the smaller id
    //                        (prefer_outbound, opposite at each end by construction).
    //   different wires    ⇒ a dial race whose attempts both got through. Both ends
    //                        see the transports and rank them by the same explicit
    //                        order (transport_rank above), so neither can rank the
    //                        same pair differently.
    //   same role and wire ⇒ a reconnect, not a simultaneous pair: the old link is
    //                        stale or already dead, so the newcomer is the live one.
    if (prevails(info, cur.info, prefer_outbound)) {
        const PeerRoute loser = cur.route;
        cur = Entry{.info = info, .route = route, .in_transit = cur.in_transit};
        return {.result = AddResult::Replaced, .close = loser};
    }
    return {.result = AddResult::Rejected,
            .close = route}; // existing wins; caller closes the new connection
}

std::vector<Address> PeerTable::add_addresses(const PeerId& id, PeerRoute route,
                                              const std::vector<Address>& addresses) {
    std::vector<Address> added;
    const std::unique_lock lock(mutex_);
    auto it = peers_.find(id);
    if (it == peers_.end() || it->second.route != route) {
        return added;
    }

    std::vector<Address>& known = it->second.info.addresses;
    for (const Address& addr : addresses) {
        if (known.size() >= kMaxAddressesPerPeer) {
            break;
        }
        if (std::ranges::find(known, addr) != known.end()) {
            continue; // dedup
        }
        known.push_back(addr);
        added.push_back(addr);
    }
    return added;
}

bool PeerTable::supersede(const PeerInfo& info, PeerRoute current, PeerRoute route) {
    const std::unique_lock lock(mutex_);
    auto it = peers_.find(info.id);
    if (it == peers_.end() || it->second.route != current) {
        return false;
    }
    it->second = Entry{.info = info, .route = route, .in_transit = it->second.in_transit};
    return true;
}

std::optional<PeerTable::Destination> PeerTable::destination(const PeerId& id) const {
    const std::shared_lock lock(mutex_);
    auto it = peers_.find(id);
    if (it == peers_.end()) {
        return std::nullopt;
    }
    return Destination{.route = it->second.route,
                       .writable = it->second.writable,
                       .in_transit = it->second.in_transit};
}

bool PeerTable::all_writable() const {
    const std::shared_lock lock(mutex_);
    return std::ranges::all_of(peers_, [](const auto& kv) { return kv.second.writable; });
}

void PeerTable::set_writable(const PeerId& id, PeerRoute route, bool writable) {
    const std::unique_lock lock(mutex_);
    auto it = peers_.find(id);
    if (it == peers_.end() || it->second.route != route) {
        return;
    }
    it->second.writable = writable;
    if (writable) {
        it->second.in_transit->refused = false; // the caller reports this opening
    }
}

bool PeerTable::set_path(const PeerId& id, PeerRoute route, const PathStats& stats) {
    const std::unique_lock lock(mutex_);
    auto it = peers_.find(id);
    if (it == peers_.end() || it->second.route != route) {
        return false;
    }
    it->second.path = stats;
    return true;
}

std::optional<PathStats> PeerTable::path(const PeerId& id) const {
    const std::shared_lock lock(mutex_);
    auto it = peers_.find(id);
    if (it == peers_.end() || !it->second.path.valid) {
        return std::nullopt;
    }
    return it->second.path;
}

void PeerTable::set_supported_transports(const PeerId& id, PeerRoute route, uint8_t mask) {
    const std::unique_lock lock(mutex_);
    auto it = peers_.find(id);
    if (it == peers_.end() || it->second.route != route) {
        return;
    }
    it->second.info.supported_transports = mask;
}

void PeerTable::set_endpoint(const PeerId& id, PeerRoute route, std::optional<Address> endpoint) {
    const std::unique_lock lock(mutex_);
    auto it = peers_.find(id);
    if (it == peers_.end() || it->second.route != route) {
        return;
    }
    it->second.info.endpoint = endpoint;
}

bool PeerTable::remove(const PeerId& id, PeerRoute route) {
    const std::unique_lock lock(mutex_);
    auto it = peers_.find(id);
    if (it == peers_.end() || it->second.route != route) {
        return false;
    }
    peers_.erase(it);
    count_.fetch_sub(1, std::memory_order_relaxed);
    return true;
}

std::optional<PeerRoute> PeerTable::route(const PeerId& id) const {
    const std::shared_lock lock(mutex_);
    auto it = peers_.find(id);
    if (it == peers_.end()) {
        return std::nullopt;
    }
    return it->second.route;
}

std::optional<PeerInfo> PeerTable::info(const PeerId& id) const {
    const std::shared_lock lock(mutex_);
    auto it = peers_.find(id);
    if (it == peers_.end()) {
        return std::nullopt;
    }
    return it->second.info;
}

bool PeerTable::contains(const PeerId& id) const {
    const std::shared_lock lock(mutex_);
    return peers_.find(id) != peers_.end();
}

std::vector<PeerInfo> PeerTable::snapshot() const {
    const std::shared_lock lock(mutex_);
    std::vector<PeerInfo> out;
    out.reserve(peers_.size());
    for (const auto& [id, entry] : peers_) {
        out.push_back(entry.info);
    }
    return out;
}

std::vector<PeerRoute> PeerTable::routes() const {
    const std::shared_lock lock(mutex_);
    std::vector<PeerRoute> out;
    out.reserve(peers_.size());
    for (const auto& [id, entry] : peers_) {
        out.push_back(entry.route);
    }
    return out;
}

} // namespace librats
