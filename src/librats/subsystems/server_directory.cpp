#include "librats/subsystems/server_directory.h"

#include <algorithm>

namespace librats {

std::vector<ServerDirectory::News> ServerDirectory::hear(const PeerId& server, bool first, bool last,
                                                         std::vector<Entry> entries) {
    std::vector<News> news;
    Server& from = servers_[server];
    from.lost.reset();
    if (first) ++from.telling;
    for (Entry& entry : entries) {
        const auto of_server = [&](const Held& held) { return held.server == server; };
        if (entry.what == What::Gone) {
            const auto peers = heard_.find(entry.key);
            if (peers == heard_.end()) continue;
            const auto peer = peers->second.find(entry.peer);
            if (peer == peers->second.end()) continue;
            const auto held = std::find_if(peer->second.begin(), peer->second.end(), of_server);
            if (held == peer->second.end()) continue;
            peer->second.erase(held);
            --from.records;
            --size_;
            if (!peer->second.empty()) continue;  // at another server still
            peers->second.erase(peer);
            if (peers->second.empty()) heard_.erase(peers);
            news.push_back({What::Gone, entry.key, entry.peer});
            continue;
        }
        const auto peers = heard_.find(entry.key);
        const auto peer  = peers == heard_.end() ? Peers::iterator{} : peers->second.find(entry.peer);
        const bool known = peers != heard_.end() && peer != peers->second.end();
        if (known) {
            const auto held = std::find_if(peer->second.begin(), peer->second.end(), of_server);
            if (held != peer->second.end()) {
                held->endpoints = std::move(entry.endpoints);
                held->telling   = from.telling;
                if (entry.what == What::Moved) news.push_back({What::Moved, entry.key, entry.peer});
                continue;
            }
        }
        if (from.records >= most_) {
            ++refused_;
            continue;
        }
        heard_[entry.key][entry.peer].push_back({server, std::move(entry.endpoints), from.telling});
        ++from.records;
        ++size_;
        if (!known) {
            news.push_back({What::Registered, entry.key, entry.peer});
        } else if (entry.what == What::Moved) {
            news.push_back({What::Moved, entry.key, entry.peer});
        }
    }
    if (last) {
        const uint32_t telling = from.telling;
        std::vector<News> gone = drop(
            [&](const Held& held) { return held.server == server && held.telling != telling; });
        news.insert(news.end(), gone.begin(), gone.end());
    }
    return news;
}

void ServerDirectory::lost(const PeerId& server, Clock::time_point now) {
    if (const auto it = servers_.find(server); it != servers_.end()) it->second.lost = now;
}

std::vector<ServerDirectory::News> ServerDirectory::expire(Clock::time_point before) {
    std::vector<PeerId> gone;
    for (const auto& [id, server] : servers_)
        if (server.lost && *server.lost < before) gone.push_back(id);
    if (gone.empty()) return {};
    std::vector<News> news = drop([&](const Held& held) {
        return std::find(gone.begin(), gone.end(), held.server) != gone.end();
    });
    for (const PeerId& id : gone) servers_.erase(id);
    return news;
}

std::vector<ServerDirectory::News> ServerDirectory::forget(const PeerId& server) {
    following_.erase(server);
    if (servers_.count(server) == 0) return {};
    std::vector<News> news = drop([&](const Held& held) { return held.server == server; });
    servers_.erase(server);
    return news;
}

// Over every record: for what happens as servers come and go, not as peers do.
std::vector<ServerDirectory::News> ServerDirectory::drop(const std::function<bool(const Held&)>& gone) {
    std::vector<News> news;
    for (auto peers = heard_.begin(); peers != heard_.end();) {
        for (auto peer = peers->second.begin(); peer != peers->second.end();) {
            std::vector<Held>& held = peer->second;
            for (auto it = held.begin(); it != held.end();) {
                if (!gone(*it)) {
                    ++it;
                    continue;
                }
                --servers_[it->server].records;
                --size_;
                it = held.erase(it);
            }
            if (held.empty()) {
                news.push_back({What::Gone, peers->first, peer->first});
                peer = peers->second.erase(peer);
            } else {
                ++peer;
            }
        }
        peers = peers->second.empty() ? heard_.erase(peers) : std::next(peers);
    }
    return news;
}

std::vector<ServerDirectory::Known> ServerDirectory::under(const Key& key) const {
    std::vector<Known> out;
    const auto peers = heard_.find(key);
    if (peers == heard_.end()) return out;
    for (const auto& [id, held] : peers->second) {
        Known known{id, {}, {}};
        for (const Held& at : held) {
            known.servers.push_back(at.server);
            // A NAT that maps the peer anew for each server shows each of them
            // another port: all of them are its.
            for (const Address& endpoint : at.endpoints)
                if (std::find(known.endpoints.begin(), known.endpoints.end(), endpoint) ==
                    known.endpoints.end())
                    known.endpoints.push_back(endpoint);
        }
        out.push_back(std::move(known));
    }
    return out;
}

size_t ServerDirectory::count(const Key& key, const std::function<bool(const PeerId&)>& counts) const {
    const auto peers = heard_.find(key);
    if (peers == heard_.end()) return 0;
    return static_cast<size_t>(std::count_if(peers->second.begin(), peers->second.end(),
                                             [&](const auto& peer) { return counts(peer.first); }));
}

std::vector<PeerId> ServerDirectory::peers(size_t least) const {
    std::unordered_map<PeerId, size_t, PeerId::Hash> keys;
    for (const auto& [key, peers] : heard_)
        for (const auto& [peer, held] : peers) ++keys[peer];
    std::vector<PeerId> out;
    for (const auto& [peer, n] : keys)
        if (n >= least) out.push_back(peer);
    return out;
}

std::vector<PeerId> ServerDirectory::servers_of(const Key& key, const PeerId& peer) const {
    std::vector<PeerId> out;
    if (const auto peers = heard_.find(key); peers != heard_.end())
        if (const auto held = peers->second.find(peer); held != peers->second.end())
            for (const Held& at : held->second) out.push_back(at.server);
    return out;
}

void ServerDirectory::follow(const PeerId& server,
                             const std::vector<std::pair<Key, PeerId>>& registered) {
    Following& following = following_[server];
    following = Following{};
    for (const auto& pair : registered) following.pairs.emplace(pair, false);
}

void ServerDirectory::changed(const Key& key, const PeerId& peer, bool moved) {
    for (auto& [server, following] : following_) following.pairs[{key, peer}] |= moved;
}

std::optional<ServerDirectory::Batch> ServerDirectory::next(const PeerId& server, size_t most) {
    const auto it = following_.find(server);
    if (it == following_.end()) return std::nullopt;
    Following& following = it->second;
    // Nothing registered is told too, once: a server that has none has none left.
    if (following.pairs.empty() && !following.last) return std::nullopt;
    Batch batch;
    batch.first = std::exchange(following.first, false);
    while (batch.pairs.size() < most && !following.pairs.empty()) {
        const auto pair = following.pairs.begin();
        batch.pairs.emplace_back(pair->first, pair->second);
        following.pairs.erase(pair);
    }
    if (following.pairs.empty()) batch.last = std::exchange(following.last, false);
    return batch;
}

std::vector<PeerId> ServerDirectory::followers() const {
    std::vector<PeerId> out;
    for (const auto& [server, following] : following_) out.push_back(server);
    return out;
}

void ServerDirectory::clear() {
    size_ = 0;
    heard_.clear();
    servers_.clear();
    following_.clear();
}

} // namespace librats
