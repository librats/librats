#include "librats/subsystems/rendezvous.h"

#include "librats/core/event_bus.h"
#include "librats/crypto/digest.h"
#include "librats/node/dial_service.h"
#include "librats/node/host_events.h"
#include "librats/node/node_context.h"
#include "librats/peer/peer.h"
#include "librats/subsystems/hole_punch_service.h"
#include "librats/subsystems/relay_service.h"
#include "librats/core/log.h"
#include "librats/wire/address_codec.h"

#include <degitx/async/sleep.hpp>
#include <degitx/core/byte_io.hpp>
#include <degitx/net/resolve.hpp>

#include <algorithm>
#include <cstring>
#include <utility>

namespace librats {

namespace {

namespace async = degitx::async;
using Clock = std::chrono::steady_clock;

constexpr uint8_t kVersion    = 1;
constexpr uint8_t kOpHello    = 0;
constexpr uint8_t kOpRegister = 1;
constexpr uint8_t kOpPeers    = 2;
constexpr uint8_t kOpMoved    = 3;
constexpr uint8_t kOpServers  = 4;
constexpr uint8_t kOpWatch    = 5;
constexpr uint8_t kOpWatched  = 6;
constexpr uint8_t kOpUnregister = 7;
constexpr uint8_t kOpShared   = 8;
constexpr uint8_t kOpAt       = 9;

constexpr uint8_t kPartFirst = 1;
constexpr uint8_t kPartLast  = 2;

/// Peers one Peers message names, and endpoints each: a cap on what one
/// server's word makes this node dial.
constexpr size_t kMaxPeersPerMessage = 64;
constexpr size_t kMaxEndpoints       = 4;
/// Servers one Servers message names.
constexpr size_t kMaxServersPerMessage = 64;
/// Registrations one Shared message tells of, and servers a peer is told to be
/// at: neither message longer than a full Watched, the most an older node reads.
constexpr size_t kMaxShared   = 100;
constexpr size_t kMaxServersAt = 4;

/// The longest honest message: a full Peers, or a full Watched.
constexpr size_t kMaxMessageSize =
    (std::max)(3 + kMaxPeersPerMessage * (PeerId::kSize + 1 + kMaxEndpoints * kMaxAddressSize),
               4 + Rendezvous::kWatchesAtMost * (std::tuple_size_v<Rendezvous::Key> + 2));

/// How often the tasks look at what is due.
constexpr auto kTick = std::chrono::milliseconds(250);

/// Between dials of one server of a network at its addresses, one after another:
/// what a dial takes to come up over the farther path, or over TCP.
constexpr auto kNextAddress = std::chrono::milliseconds(2500);

/// A peer's link gone dead has the servers spoken to at most this often: again
/// if what was said first went out before the way did (a VPN still connecting).
constexpr auto kSpeakAgain = std::chrono::seconds(2);

/// What a peer says of itself first on a link (identify) is waited for so long:
/// lost, as it may be where a standby takes over, it is told of without.
constexpr auto kIdentifiesWithin = std::chrono::seconds(5);

/// Where a peer may be dialed, best first: the endpoint its UDP packets come
/// from, then what it identified itself with.
std::vector<Address> endpoints_of(const PeerInfo& info) {
    std::vector<Address> out;
    auto add = [&](const Address& a) {
        if (out.size() < kMaxEndpoints && is_dialable(a) &&
            std::find(out.begin(), out.end(), a) == out.end())
            out.push_back(a);
    };
    if (info.transport == TransportKind::Udp && info.endpoint) add(*info.endpoint);
    for (const Address& a : info.addresses) add(a);
    return out;
}

async::Task<std::optional<Address>> resolve(async::ThreadPool& pool, HostAddress at) {
    auto ips = co_await degitx::net::resolve(pool, at.host, {.family = IpFamily::v4});
    if (!ips) ips = co_await degitx::net::resolve(pool, at.host, {.family = IpFamily::v6});
    if (!ips) {
        DEGITX_LOG_DEBUG(kLogRendezvous, "{}", ips.error().message());
        co_return std::nullopt;
    }
    co_return Address{ips->front(), at.port};
}

} // namespace

Rendezvous::Key Rendezvous::key_of(const std::string& key) {
    return sha256(key);
}

std::vector<Address> Rendezvous::choose(const Key& key, const std::vector<Address>& candidates,
                                        size_t count) {
    struct Ranked {
        uint64_t rank;
        Address  at;
    };
    std::vector<Ranked> ranked;
    for (const Address& at : candidates) {
        if (std::any_of(ranked.begin(), ranked.end(),
                        [&](const Ranked& r) { return r.at.ip == at.ip; }))
            continue;
        // SHA-256(key ‖ ip): its first eight bytes, big-endian.
        Bytes input(key.begin(), key.end());
        degitx::append_bytes(input, at.ip.bytes());
        const Sha256Digest hash = sha256(input);
        ranked.push_back({degitx::read_be<uint64_t>(hash.data()), at});
    }
    std::sort(ranked.begin(), ranked.end(),
              [](const Ranked& a, const Ranked& b) { return a.rank > b.rank; });
    std::vector<Address> out;
    for (size_t i = 0; i < ranked.size() && i < count; ++i) out.push_back(ranked[i].at);
    return out;
}

Rendezvous::Rendezvous() : Rendezvous(Config()) {}

Rendezvous::Rendezvous(Config config) : config_(std::move(config)), directory_(config_.max_shared) {
    for (Server& server : config_.network)
        servers_of_network_.push_back(
            NetworkServer{.id = server.id, .at = std::move(server.at), .backoff = config_.redial});
    for (const std::string& key : config_.keys) keys_.push_back(key_of(key));
    for (const std::string& key : config_.watched) {
        const Key hashed = key_of(key);
        if (watched_.size() < kWatchesAtMost &&
            std::none_of(watched_.begin(), watched_.end(),
                         [&](const Watch& w) { return w.key == hashed; }))
            watched_.push_back({hashed, key});
    }
    for (const HostAddress& at : config_.servers)
        server_dials_.push_back(ServerDial{at, std::nullopt, {}, config_.redial});
}

Rendezvous::~Rendezvous() = default;

void Rendezvous::attach(NodeContext& ctx) {
    network_  = &ctx.network;
    services_ = &ctx.services;
    dial_     = ctx.services.get<DialService>();
    runtime_  = &ctx.runtime;
    network_->on(MessageType::Rendezvous,
                 [this](const Peer& peer, ByteView payload) { handle(peer, payload); });
    network_->on_peer_connected([this](const Peer& peer) { on_connected(peer.id()); });
    // Hello, or a registration, may have gone on the link that lost.
    network_->on_peer_rerouted([this](const Peer& peer) { on_connected(peer.id()); });
    network_->on_peer_disconnected(
        [this](const PeerId& peer, CloseReason) { on_disconnected(peer); });
    network_->on_peer_moved([this](const Peer& peer) { on_moved(peer.id()); });
    if (config_.serve)
        network_->on_peer_writable([this](const Peer& peer) { share(peer.id()); });
    // What kept a server from being reached may have been the network left.
    ctx.events.on<NetworkChanged>([this](const NetworkChanged&) { dial_afresh(); });
    // Whether a link to a peer answers is in its path samples, which only a node
    // that meets others needs: one that has no keys yet may be given some.
    if (!config_.serve || !keys_.empty() || !server_dials_.empty())
        network_->on_peer_path([this](const Peer& peer, const PathStats& path) { on_path(peer.id(), path); });
}

Status Rendezvous::start() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        refresh_at_ = Clock::now() + config_.refresh;
    }
    dial_afresh();
    running_.store(true);
    tasks_.emplace(runtime_->loop());
    tasks_->spawn(choose_servers());
    tasks_->spawn(keep_servers());
    tasks_->spawn(keep_meeting());
    return {};
}

void Rendezvous::stop() {
    running_.store(false);
    tasks_.reset();
    std::lock_guard<std::mutex> lock(mutex_);
    servers_.clear();
    at_servers_.clear();
    leaving_.clear();
    unreached_.clear();
    registered_.clear();
    keys_of_.clear();
    budgets_.clear();
    watch_budgets_.clear();
    servers_told_.clear();
    watchers_.clear();
    watches_of_.clear();
    watch_count_ = 0;
    counts_.clear();
    seen_.clear();
    kept_.clear();
    rerouted_.clear();
    directory_.clear();
}

std::vector<PeerId> Rendezvous::servers() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<PeerId> out(servers_.begin(), servers_.end());
    for (const PeerId& peer : at_servers_)
        if (servers_.count(peer) == 0) out.push_back(peer);
    return out;
}

std::vector<Address> Rendezvous::chosen() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return chosen_;
}

bool Rendezvous::is_server(const PeerId& peer) const {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (servers_.count(peer) != 0 || at_servers_.count(peer) != 0) return true;
        if (network_server(peer)) return true;
    }
    // Asked from a connected handler that ran before ours.
    return running_.load() && at_server_address(peer);
}

std::vector<Rendezvous::ServerState> Rendezvous::network() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ServerState> out;
    for (const NetworkServer& server : servers_of_network_)
        out.push_back({server.id, kept_.count(server.id) != 0, server.unanswered});
    return out;
}

std::vector<Rendezvous::GivenState> Rendezvous::given() const {
    std::vector<ServerDial> dials;
    std::vector<PeerId>     connected;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        dials.assign(server_dials_.begin(),
                     server_dials_.begin() +
                         static_cast<std::ptrdiff_t>((std::min)(config_.servers.size(), server_dials_.size())));
        connected.assign(at_servers_.begin(), at_servers_.end());
    }
    std::vector<Address> at;
    for (const PeerId& server : connected)
        if (const std::optional<PeerInfo> info = network_->peer_info(server))
            at.insert(at.end(), info->addresses.begin(), info->addresses.end());
    std::vector<GivenState> out;
    for (const ServerDial& dial : dials)
        out.push_back({dial.at, dial.resolved && std::find(at.begin(), at.end(), *dial.resolved) != at.end()});
    return out;
}

size_t Rendezvous::shared() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return directory_.size();
}

size_t Rendezvous::registrations() const {
    std::lock_guard<std::mutex> lock(mutex_);
    size_t n = 0;
    for (const auto& [key, registered] : registered_) n += registered.peers.size();
    return n;
}

Rendezvous::Peers Rendezvous::registered_peers(size_t least) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto here = [&](const PeerId& peer) {
        const auto keys = keys_of_.find(peer);
        return keys != keys_of_.end() && keys->second.size() >= least;
    };
    Peers peers;
    for (const auto& [peer, keys] : keys_of_) peers.here += here(peer);
    peers.anywhere = peers.here;
    for (const PeerId& peer : directory_.peers(least)) peers.anywhere += !here(peer);
    return peers;
}

size_t Rendezvous::registered_keys() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return registered_.size();
}

Rendezvous::Refused Rendezvous::refused() const {
    std::lock_guard<std::mutex> lock(mutex_);
    Refused refused = refused_;
    refused.shared  = directory_.refused();
    return refused;
}

size_t Rendezvous::watches() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return watch_count_;
}

size_t Rendezvous::registered(const std::string& key) const {
    const Key hashed = key_of(key);
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = seen_.find(hashed);
    return it == seen_.end() ? 0 : it->second;
}

void Rendezvous::on_watched(std::function<void(const std::string&, size_t)> handler) {
    watched_handlers_.push_back(std::move(handler));
}

// ── Inbound ─────────────────────────────────────────────────────────────────

void Rendezvous::handle(const Peer& from, ByteView payload) {
    if (!running_.load() || payload.size() < 2 || payload.size() > kMaxMessageSize) return;
    if (payload.data()[0] != kVersion) return;
    const ByteView body(payload.data() + 2, payload.size() - 2);
    switch (payload.data()[1]) {
        case kOpHello:
            on_hello(from.id());
            break;
        case kOpRegister: {
            if (!config_.serve || body.size() != std::tuple_size_v<Key>) return;
            Key key;
            std::memcpy(key.data(), body.data(), key.size());
            on_register(from.id(), key);
            break;
        }
        case kOpUnregister: {
            if (!config_.serve || body.size() != std::tuple_size_v<Key>) return;
            Key key;
            std::memcpy(key.data(), body.data(), key.size());
            on_unregister(from.id(), key);
            break;
        }
        case kOpWatch:
            if (config_.serve) on_watch(from.id(), body);
            break;
        case kOpWatched:
            on_watched_told(from.id(), body);
            break;
        case kOpPeers:
            on_peers(from.id(), body, /*moved=*/false);
            break;
        case kOpMoved:
            on_peers(from.id(), body, /*moved=*/true);
            break;
        case kOpServers:
            on_servers_told(from.id(), body);
            break;
        case kOpShared:
            if (config_.serve) on_shared(from.id(), body);
            break;
        case kOpAt:
            on_at(from.id(), body);
            break;
        default:
            break;  // an op from a newer version: ignored
    }
}

void Rendezvous::on_connected(const PeerId& peer) {
    if (!running_.load()) return;
    if (at_server_address(peer)) {
        std::lock_guard<std::mutex> lock(mutex_);
        at_servers_.insert(peer);
    }
    bool spare = false;
    bool left  = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        // One let go of has come on another link than the one being closed: this
        // one is closed too, unless the peer is a server again.
        if (at_servers_.count(peer) != 0 || network_server(peer)) {
            leaving_.erase(peer);
        } else {
            left = leaving_.count(peer) != 0;
        }
        if (NetworkServer* server = network_server(peer)) {
            server->backoff    = config_.redial;
            server->unanswered = 0;
            // The race is over for one that comes after the nearest did. One
            // that is a server of the node's own as well is kept for that.
            spare = !config_.serve && !server->wanted && kept_.count(peer) == 0 &&
                    kept_.size() >= config_.nearest && at_servers_.count(peer) == 0;
            if (!spare) kept_.insert(peer);
        }
    }
    if (spare || left) {
        network_->disconnect(peer);
        return;
    }
    if (!config_.serve) return;
    const uint8_t hello[] = {kVersion, kOpHello};
    network_->send(peer, MessageType::Rendezvous, ByteView(hello, sizeof hello));
    tell_servers(peer);
    // On another link than before: where it is dialed may be another too, and is
    // not known until it has said so there. The Hello has it register again, and
    // that is when the other servers are told (tell_rerouted()).
    std::lock_guard<std::mutex> lock(mutex_);
    if (keys_of_.count(peer) != 0) rerouted_[peer] = Clock::now();
}

void Rendezvous::tell_rerouted(const PeerId& peer) {
    Clock::time_point since;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = rerouted_.find(peer);
        if (it == rerouted_.end()) return;
        since = it->second;
    }
    // Registering is no proof that it did: it may have come on the link before.
    const std::optional<PeerInfo> info = network_->peer_info(peer);
    if (!info) return;  // gone: its disconnect tells
    const bool identified = !info->addresses.empty() || info->supported_transports != PeerTransportNone;
    if (!identified && Clock::now() - since < kIdentifiesWithin) return;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = rerouted_.find(peer);
        // On yet another link meanwhile: told once it has registered there.
        if (it == rerouted_.end() || it->second != since) return;
        rerouted_.erase(it);
        const auto keys = keys_of_.find(peer);
        if (keys == keys_of_.end()) return;
        for (const Key& key : keys->second) directory_.changed(key, peer);
    }
    share();
}

bool Rendezvous::at_server_address(const PeerId& peer) const {
    std::vector<Address> servers;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const ServerDial& server : server_dials_)
            if (server.resolved) servers.push_back(*server.resolved);
    }
    if (servers.empty()) return false;
    const std::optional<PeerInfo> info = network_->peer_info(peer);
    return info && std::any_of(info->addresses.begin(), info->addresses.end(), [&](const Address& a) {
        return std::find(servers.begin(), servers.end(), a) != servers.end();
    });
}

void Rendezvous::on_server_found(std::function<void(const PeerId&)> handler) {
    found_handlers_.push_back(std::move(handler));
}

void Rendezvous::on_servers(
    std::function<void(const PeerId&, const std::vector<Address>&)> handler) {
    servers_handlers_.push_back(std::move(handler));
}

void Rendezvous::on_disconnected(const PeerId& peer) {
    Tell tell;
    Changes changes;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (kept_.erase(peer) != 0) {
            // Whichever answers takes its place — the one lost last of all.
            const auto now = Clock::now();
            for (NetworkServer& server : servers_of_network_) {
                server.next    = server.id == peer ? now + config_.redial : now;
                server.backoff = config_.redial;
                if (server.id == peer) server.wanted = false;
            }
        }
        directory_.unfollow(peer);
        directory_.lost(peer, Clock::now());
        rerouted_.erase(peer);
        servers_.erase(peer);
        at_servers_.erase(peer);
        leaving_.erase(peer);
        budgets_.erase(peer);
        watch_budgets_.erase(peer);
        servers_told_.erase(peer);
        // A server lost: what it told counts no longer.
        if (const auto counts = counts_.find(peer); counts != counts_.end()) {
            const std::map<Key, size_t> told = std::move(counts->second);
            counts_.erase(counts);
            for (const auto& [key, n] : told) recount(key, changes);
        }
        if (const auto watches = watches_of_.find(peer); watches != watches_of_.end()) {
            for (const Key& key : watches->second) {
                const auto it = watchers_.find(key);
                if (it == watchers_.end()) continue;
                it->second.erase(peer);
                if (it->second.empty()) watchers_.erase(it);
            }
            watch_count_ -= watches->second.size();
            watches_of_.erase(watches);
        }
        if (const auto keys = keys_of_.find(peer); keys != keys_of_.end()) {
            for (const Key& key : keys->second) {
                const auto it = registered_.find(key);
                if (it == registered_.end()) continue;
                it->second.peers.erase(peer);
                if (it->second.peers.empty()) registered_.erase(it);
                directory_.changed(key, peer);
                tell_watchers(key, tell);
            }
            keys_of_.erase(keys);
        }
    }
    send_told(tell);
    run_watched(changes);
    share();
}

void Rendezvous::leave(const PeerId& server) {
    servers_.erase(server);
    at_servers_.erase(server);
    leaving_.insert(server);
}

void Rendezvous::on_hello(const PeerId& server) {
    bool found = false;
    bool again = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (leaving_.count(server) != 0) return;
        const bool of_network = network_server(server) != nullptr;
        if (of_network && kept_.count(server) == 0) return;  // being closed
        // All that is registered here, again as well: what was on its way on a
        // link that lost to another is lost with it.
        if (of_network && config_.serve) {
            std::vector<std::pair<Key, PeerId>> all;
            for (const auto& [key, registered] : registered_)
                for (const PeerId& peer : registered.peers) all.emplace_back(key, peer);
            directory_.follow(server, all);
        }
        if (servers_.insert(server).second) {
            ++servers_came_;
            found = at_servers_.count(server) == 0;
        } else {
            again = true;
        }
    }
    if (found)
        for (const auto& handler : found_handlers_) handler(server);
    size_t keys = 0;
    size_t watched = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        keys = keys_.size();
        watched = watched_.size();
    }
    // Said again when a link to the server lost a race to another (rerouted):
    // what went on the one lost may be lost with it.
    if (again) {
        DEGITX_LOG_DEBUG(kLogRendezvous, "Server {} said Hello again", server.short_hex());
    } else {
        DEGITX_LOG_INFO(kLogRendezvous, "Server {} is up; registering {} key(s), watching {}",
                        server.short_hex(), keys, watched);
    }
    register_keys(server);
    send_watch(server);
    if (config_.serve) share(server);
}

void Rendezvous::register_keys(const PeerId& server) {
    std::vector<Key> keys;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        keys = keys_;
    }
    register_keys(server, keys);
}

void Rendezvous::register_keys(const PeerId& server, const std::vector<Key>& keys) {
    for (const Key& key : keys) {
        Bytes message{kVersion, kOpRegister};
        message.insert(message.end(), key.begin(), key.end());
        network_->send(server, MessageType::Rendezvous, ByteView(message));
    }
}

void Rendezvous::unregister_keys(const PeerId& server, const std::vector<Key>& keys) {
    for (const Key& key : keys) {
        Bytes message{kVersion, kOpUnregister};
        message.insert(message.end(), key.begin(), key.end());
        network_->send(server, MessageType::Rendezvous, ByteView(message));
    }
}

void Rendezvous::set_keys(const std::vector<std::string>& keys) {
    std::vector<Key> hashed;
    for (const std::string& key : keys) hashed.push_back(key_of(key));
    std::vector<Key> added, removed;
    std::vector<PeerId> servers;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const Key& key : hashed)
            if (std::find(keys_.begin(), keys_.end(), key) == keys_.end()) added.push_back(key);
        for (const Key& key : keys_)
            if (std::find(hashed.begin(), hashed.end(), key) == hashed.end()) removed.push_back(key);
        keys_ = std::move(hashed);
        if (running_.load()) servers.assign(servers_.begin(), servers_.end());
    }
    if (added.empty() && removed.empty()) return;
    DEGITX_LOG_DEBUG(kLogRendezvous, "Registering {} new key(s), taking back {}, with {} server(s)",
                     added.size(), removed.size(), servers.size());
    for (const PeerId& server : servers) {
        unregister_keys(server, removed);
        register_keys(server, added);
    }
}

void Rendezvous::set_watched(const std::vector<std::string>& keys) {
    std::vector<Watch> watched;
    for (const std::string& key : keys) {
        const Key hashed = key_of(key);
        if (watched.size() < kWatchesAtMost &&
            std::none_of(watched.begin(), watched.end(),
                         [&](const Watch& w) { return w.key == hashed; }))
            watched.push_back({hashed, key});
    }
    if (watched.size() < keys.size())
        DEGITX_LOG_DEBUG(kLogRendezvous, "Watching {} of {} key(s)", watched.size(), keys.size());
    std::vector<PeerId> servers;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const bool same = watched.size() == watched_.size() &&
                          std::equal(watched.begin(), watched.end(), watched_.begin(),
                                     [](const Watch& a, const Watch& b) { return a.key == b.key; });
        if (same) return;
        // One no longer watched is no longer told of.
        for (auto it = seen_.begin(); it != seen_.end();) {
            const Key& key = it->first;
            if (std::none_of(watched.begin(), watched.end(), [&](const Watch& w) { return w.key == key; }))
                it = seen_.erase(it);
            else
                ++it;
        }
        for (auto& [server, counts] : counts_)
            for (auto it = counts.begin(); it != counts.end();) {
                const Key& key = it->first;
                if (std::none_of(watched.begin(), watched.end(), [&](const Watch& w) { return w.key == key; }))
                    it = counts.erase(it);
                else
                    ++it;
            }
        watched_ = std::move(watched);
        watched_changed_ = true;
        if (running_.load()) servers.assign(servers_.begin(), servers_.end());
    }
    for (const PeerId& server : servers) send_watch(server, /*even_none=*/true);
}

void Rendezvous::send_watch(const PeerId& server, bool even_none) {
    Bytes message{kVersion, kOpWatch, 0, 0};
    size_t count = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const Watch& w : watched_) {
            message.insert(message.end(), w.key.begin(), w.key.end());
            ++count;
        }
    }
    if (count == 0 && !even_none) return;
    degitx::write_be(message.data() + 2, static_cast<uint16_t>(count));
    network_->send(server, MessageType::Rendezvous, ByteView(message));
}

namespace {

/// Whether one more fits in `budget`'s window (a Rendezvous::Budget).
template <typename Budget>
bool spend_of(Budget& budget, size_t most, std::chrono::milliseconds window) {
    const auto now = Clock::now();
    if (now - budget.window_started > window) {
        budget.window_started = now;
        budget.spent = 0;
    }
    return ++budget.spent <= most;
}

} // namespace

bool Rendezvous::spend(const PeerId& peer) {
    return spend_of(budgets_[peer], config_.request_budget, config_.request_window);
}

bool Rendezvous::spend_watch(const PeerId& peer) {
    return spend_of(watch_budgets_[peer], config_.watch_budget, config_.request_window);
}

void Rendezvous::on_register(const PeerId& peer, const Key& key) {
    std::vector<Known>  others;
    std::vector<PeerId> others_here;
    std::vector<Known>  newcomer;
    bool kept = false;
    Tell tell;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!spend(peer)) return;

        auto it = registered_.find(key);
        if (it != registered_.end())
            for (const PeerId& other : it->second.peers)
                if (other != peer && others_here.size() < kMaxPeersPerMessage)
                    others_here.push_back(other);
        others   = known_under(key, peer);
        newcomer = {known_here(key, peer)};
        std::vector<Key>& keys = keys_of_[peer];
        const bool has_key = std::find(keys.begin(), keys.end(), key) != keys.end();
        if (!has_key && keys.size() < config_.max_keys_per_peer &&
            (it != registered_.end() || registered_.size() < config_.max_keys)) {
            if (it == registered_.end()) it = registered_.emplace(key, Registered{}).first;
            if (it->second.peers.size() < config_.max_peers_per_key) {
                it->second.peers.insert(peer);
                keys.push_back(key);
                kept = true;
            } else if (it->second.peers.empty()) {
                registered_.erase(it);
            }
        }
        if (!has_key && !kept) ++refused_.registrations;
        if (keys.empty()) keys_of_.erase(peer);
        if (kept) {
            tell_watchers(key, tell);
            directory_.changed(key, peer);
        }
    }
    send_told(tell);
    tell_servers(peer);
    tell_rerouted(peer);
    if (others.empty() && !kept) return;

    // The newcomer and the others hear of each other at once: their dials cross.
    // Those at another server hear of it from there, by what is shared below.
    if (!others.empty()) {
        locate(others);
        tell_peers(kOpPeers, {peer}, others);
    }
    if (kept) {
        if (!others_here.empty()) {
            locate(newcomer);
            tell_peers(kOpPeers, others_here, newcomer);
        }
        share();
    }
    DEGITX_LOG_DEBUG(kLogRendezvous, "Peer {} registered, meeting {} other(s)", peer.short_hex(),
                     others.size());
}

void Rendezvous::on_unregister(const PeerId& peer, const Key& key) {
    Tell tell;
    {
        // Free: it only lessens what is kept, and what it tells watchers a
        // registration (spent) told before.
        std::lock_guard<std::mutex> lock(mutex_);
        const auto keys = keys_of_.find(peer);
        if (keys == keys_of_.end()) return;
        const auto at = std::find(keys->second.begin(), keys->second.end(), key);
        if (at == keys->second.end()) return;
        keys->second.erase(at);
        if (keys->second.empty()) keys_of_.erase(keys);
        if (const auto it = registered_.find(key); it != registered_.end()) {
            it->second.peers.erase(peer);
            if (it->second.peers.empty()) registered_.erase(it);
        }
        directory_.changed(key, peer);
        tell_watchers(key, tell);
    }
    send_told(tell);
    share();
    DEGITX_LOG_DEBUG(kLogRendezvous, "Peer {} took a key back", peer.short_hex());
}

void Rendezvous::on_watch(const PeerId& peer, ByteView body) {
    degitx::ByteReader in(body.as_bytes());
    const auto count = in.read_be<uint16_t>();
    // Exactly the keys it names: each read below is then in range.
    if (!count || *count > kWatchesAtMost || in.remaining() != *count * std::tuple_size_v<Key>)
        return;
    std::vector<std::pair<Key, size_t>> answer;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!spend_watch(peer)) return;
        // In place of what it watched.
        if (const auto old = watches_of_.find(peer); old != watches_of_.end()) {
            for (const Key& key : old->second) {
                const auto it = watchers_.find(key);
                if (it == watchers_.end()) continue;
                it->second.erase(peer);
                if (it->second.empty()) watchers_.erase(it);
            }
            watch_count_ -= old->second.size();
            watches_of_.erase(old);
        }
        std::vector<Key> kept;
        for (size_t i = 0; i < *count; ++i) {
            Key key;
            const auto key_in = in.read_bytes(key.size());
            if (!key_in) break;
            std::memcpy(key.data(), key_in->data(), key.size());
            if (kept.size() >= config_.max_watches_per_peer || watch_count_ >= config_.max_watches) {
                refused_.watches += *count - i;  // and none after it
                break;
            }
            if (std::find(kept.begin(), kept.end(), key) != kept.end()) continue;
            auto& watchers = watchers_[key];
            if (watchers.size() >= config_.max_watchers_per_key) {
                if (watchers.empty()) watchers_.erase(key);
                ++refused_.watches;
                continue;
            }
            watchers.insert(peer);
            kept.push_back(key);
            ++watch_count_;
            answer.emplace_back(key, count_under(key, peer));
        }
        if (!kept.empty()) watches_of_[peer] = std::move(kept);
    }
    // Every key kept answered, those none is under too: the watcher's counts
    // are this server's from now on.
    Tell tell;
    tell[peer] = std::move(answer);
    send_told(tell);
    DEGITX_LOG_DEBUG(kLogRendezvous, "Peer {} watches {} key(s)", peer.short_hex(),
                     tell[peer].size());
}

void Rendezvous::tell_watchers(const Key& key, Tell& tell) const {
    const auto watchers = watchers_.find(key);
    if (watchers == watchers_.end()) return;
    for (const PeerId& watcher : watchers->second) {
        const size_t n = count_under(key, watcher);
        auto& told = tell[watcher];
        // Once per key: a later count in place of an earlier one.
        const auto same = std::find_if(told.begin(), told.end(),
                                       [&](const auto& t) { return t.first == key; });
        if (same != told.end()) {
            same->second = n;
        } else {
            told.emplace_back(key, n);
        }
    }
}

void Rendezvous::send_told(const Tell& tell) {
    for (const auto& [watcher, told] : tell) {
        Bytes message{kVersion, kOpWatched, 0, 0};
        size_t count = 0;
        for (const auto& [key, n] : told) {
            if (count == kWatchesAtMost) break;  // never more: one per key watched
            message.insert(message.end(), key.begin(), key.end());
            degitx::append_be(message, static_cast<uint16_t>((std::min)(n, size_t(0xFFFF))));
            ++count;
        }
        degitx::write_be(message.data() + 2, static_cast<uint16_t>(count));
        network_->send(watcher, MessageType::Rendezvous, ByteView(message));
    }
}

void Rendezvous::on_watched_told(const PeerId& server, ByteView body) {
    if (!is_server(server)) return;
    degitx::ByteReader in(body.as_bytes());
    const auto count = in.read_be<uint16_t>();
    // Exactly the entries it names: each read below is then in range.
    if (!count || *count > kWatchesAtMost ||
        in.remaining() != *count * (std::tuple_size_v<Key> + 2))
        return;
    Changes changes;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!running_.load()) return;
        for (size_t i = 0; i < *count; ++i) {
            Key key;
            const auto key_in = in.read_bytes(key.size());
            const auto n_in   = in.read_be<uint16_t>();
            if (!key_in || !n_in) return;
            std::memcpy(key.data(), key_in->data(), key.size());
            const size_t n = *n_in;
            if (std::none_of(watched_.begin(), watched_.end(),
                             [&](const Watch& w) { return w.key == key; }))
                continue;  // no longer watched
            counts_[server][key] = n;
            recount(key, changes);
        }
    }
    run_watched(changes);
}

void Rendezvous::recount(const Key& key, Changes& changes) {
    size_t most = 0;
    for (const auto& [server, counts] : counts_)
        if (const auto it = counts.find(key); it != counts.end()) most = (std::max)(most, it->second);
    const auto seen = seen_.find(key);
    const size_t was = seen == seen_.end() ? 0 : seen->second;
    if (most == was) return;
    if (most == 0) {
        seen_.erase(seen);
    } else {
        seen_[key] = most;
    }
    for (const Watch& w : watched_)
        if (w.key == key) changes.emplace_back(w.name, most);
}

void Rendezvous::run_watched(const Changes& changes) {
    for (const auto& [key, n] : changes)
        for (const auto& handler : watched_handlers_) handler(key, n);
}

void Rendezvous::on_moved(const PeerId& peer) {
    if (!config_.serve || !running_.load()) return;
    std::vector<Known>  others;
    std::vector<PeerId> others_here;
    std::vector<Known>  moved;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto keys = keys_of_.find(peer);
        if (keys == keys_of_.end() || !spend(peer)) return;
        for (const Key& key : keys->second) {
            directory_.changed(key, peer, /*moved=*/true);
            for (Known& other : known_under(key, peer)) {
                if (others.size() == kMaxPeersPerMessage) break;
                if (std::any_of(others.begin(), others.end(),
                                [&](const Known& o) { return o.id == other.id; }))
                    continue;
                if (keys_of_.count(other.id) != 0) others_here.push_back(other.id);
                others.push_back(std::move(other));
            }
        }
        moved = {known_here(keys->second.front(), peer)};
    }
    share();
    if (others.empty()) return;

    // As a newcomer's meeting: each side told of the other at once, their dials
    // crossing — the old links between them gone dead or not.
    locate(moved);
    tell_peers(kOpMoved, others_here, moved);
    locate(others);
    tell_peers(kOpMoved, {peer}, others);
    DEGITX_LOG_INFO(kLogRendezvous, "Peer {} moved; telling {} other(s)", peer.short_hex(),
                    others.size());
}

void Rendezvous::on_path(const PeerId& peer, const PathStats& path) {
    // Any link: one to a server gone dead is the server not yet hearing where
    // this node is, which speaking to it is what shows.
    const auto now = Clock::now();
    if (!running_.load() || path.answers(now)) return;
    std::vector<PeerId> servers;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (now - spoken_at_ < kSpeakAgain) return;
        spoken_at_ = now;
        servers.assign(servers_.begin(), servers_.end());
    }
    DEGITX_LOG_DEBUG(kLogRendezvous, "The link to {} went unanswered; registering again",
                     peer.short_hex());
    for (const PeerId& server : servers) register_keys(server);
}

void Rendezvous::tell_servers(const PeerId& peer) {
    std::vector<PeerId> servers;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        uint64_t& told = servers_told_[peer];
        if (told == servers_came_) return;
        told = servers_came_;
        for (const PeerId& server : servers_)
            if (server != peer) servers.push_back(server);
    }
    Bytes out{kVersion, kOpServers, 0};
    uint8_t count = 0;
    for (const PeerId& server : servers) {
        if (count == kMaxServersPerMessage) break;
        const std::optional<PeerInfo> info = network_->peer_info(server);
        if (!info) continue;
        const std::vector<Address> endpoints = endpoints_of(*info);
        if (endpoints.empty()) continue;
        append_address(out, endpoints.front());
        ++count;
    }
    if (count == 0) return;
    out[2] = count;
    network_->send(peer, MessageType::Rendezvous, ByteView(out));
}

// ── What the servers of the network know together ───────────────────────────

Rendezvous::NetworkServer* Rendezvous::network_server(const PeerId& id) {
    const auto it = std::find_if(servers_of_network_.begin(), servers_of_network_.end(),
                                 [&](const NetworkServer& server) { return server.id == id; });
    return it == servers_of_network_.end() ? nullptr : &*it;
}

const Rendezvous::NetworkServer* Rendezvous::network_server(const PeerId& id) const {
    return const_cast<Rendezvous*>(this)->network_server(id);
}

Rendezvous::Known Rendezvous::known_here(const Key& key, const PeerId& peer) const {
    Known known{peer, {}, {network_->local_id()}};
    for (const PeerId& server : directory_.servers_of(key, peer)) known.servers.push_back(server);
    return known;
}

std::vector<Rendezvous::Known> Rendezvous::known_under(const Key& key, const PeerId& except) const {
    std::vector<Known> out;
    const auto here = registered_.find(key);
    if (here != registered_.end()) {
        for (const PeerId& peer : here->second.peers) {
            if (out.size() == kMaxPeersPerMessage) return out;
            if (peer != except) out.push_back(known_here(key, peer));
        }
    }
    for (Known& known : directory_.under(key)) {
        if (out.size() == kMaxPeersPerMessage) return out;
        if (known.id == except || (here != registered_.end() && here->second.peers.count(known.id) != 0))
            continue;
        out.push_back(std::move(known));
    }
    return out;
}

size_t Rendezvous::count_under(const Key& key, const PeerId& except) const {
    const auto here = registered_.find(key);
    if (here == registered_.end())
        return directory_.count(key, [&](const PeerId& peer) { return peer != except; });
    const auto& peers = here->second.peers;
    return peers.size() - peers.count(except) + directory_.count(key, [&](const PeerId& peer) {
        return peer != except && peers.count(peer) == 0;
    });
}

void Rendezvous::locate(std::vector<Known>& peers) const {
    for (Known& peer : peers) {
        if (std::find(peer.servers.begin(), peer.servers.end(), network_->local_id()) == peer.servers.end())
            continue;  // where its servers said
        const std::optional<PeerInfo> info = network_->peer_info(peer.id);
        peer.endpoints = info ? endpoints_of(*info) : std::vector<Address>{};
    }
}

void Rendezvous::tell_peers(uint8_t op, const std::vector<PeerId>& to, const std::vector<Known>& peers) {
    Bytes told{kVersion, op, 0};
    Bytes at{kVersion, kOpAt, 0};
    for (const Known& peer : peers) {
        if (peer.endpoints.empty() || told[2] == kMaxPeersPerMessage) continue;
        const size_t endpoints = (std::min)(peer.endpoints.size(), kMaxEndpoints);
        append_peer_id(told, peer.id);
        told.push_back(static_cast<uint8_t>(endpoints));
        for (size_t i = 0; i < endpoints; ++i) append_address(told, peer.endpoints[i]);
        ++told[2];
        const size_t servers = (std::min)(peer.servers.size(), kMaxServersAt);
        append_peer_id(at, peer.id);
        at.push_back(static_cast<uint8_t>(servers));
        for (size_t i = 0; i < servers; ++i) append_peer_id(at, peer.servers[i]);
        ++at[2];
    }
    if (told[2] == 0) return;
    // A server alone is where whoever hears it is already.
    bool alone = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        alone = servers_of_network_.empty();
    }
    for (const PeerId& peer : to) {
        network_->send(peer, MessageType::Rendezvous, ByteView(told));
        if (!alone) network_->send(peer, MessageType::Rendezvous, ByteView(at));
    }
}

void Rendezvous::share() {
    std::vector<PeerId> servers;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        servers = directory_.followers();
    }
    for (const PeerId& server : servers) share(server);
}

void Rendezvous::share(const PeerId& server) {
    std::lock_guard<std::mutex> one_at_a_time(sharing_);
    // Full: the rest goes as there is room again (on_peer_writable) — with
    // whatever changed meanwhile, each pair once.
    while (network_->peer_writable(server)) {
        std::optional<ServerDirectory::Batch> batch;
        std::vector<bool> registered;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!running_.load()) return;
            batch = directory_.next(server, kMaxShared);
            if (!batch) return;
            for (const auto& [pair, moved] : batch->pairs) {
                const auto it = registered_.find(pair.first);
                registered.push_back(it != registered_.end() && it->second.peers.count(pair.second) != 0);
            }
        }
        Bytes out{kVersion, kOpShared, 0, 0};
        if (batch->first) out[2] |= kPartFirst;
        if (batch->last) out[2] |= kPartLast;
        for (size_t i = 0; i < batch->pairs.size(); ++i) {
            const auto& [pair, moved] = batch->pairs[i];
            std::optional<PeerInfo> info;
            if (registered[i]) info = network_->peer_info(pair.second);
            const std::vector<Address> endpoints = info ? endpoints_of(*info) : std::vector<Address>{};
            // One that went this moment is told gone; its disconnect says so again.
            // One here that no address is known of is here all the same: counted
            // where it is watched, though nobody is told to dial it.
            const auto what = !info   ? ServerDirectory::What::Gone
                              : moved ? ServerDirectory::What::Moved
                                      : ServerDirectory::What::Registered;
            out.push_back(static_cast<uint8_t>(what));
            out.insert(out.end(), pair.first.begin(), pair.first.end());
            append_peer_id(out, pair.second);
            out.push_back(static_cast<uint8_t>(endpoints.size()));
            for (const Address& a : endpoints) append_address(out, a);
            ++out[3];
        }
        network_->send(server, MessageType::Rendezvous, ByteView(out));
    }
}

void Rendezvous::on_shared(const PeerId& server, ByteView body) {
    degitx::ByteReader in(body.as_bytes());
    const auto part  = in.read_be<uint8_t>();
    const auto count = in.read_be<uint8_t>();
    if (!part || !count || *count > kMaxShared) return;
    std::vector<ServerDirectory::Entry> entries;
    for (uint8_t i = 0; i < *count; ++i) {
        ServerDirectory::Entry entry;
        const auto what = in.read_be<uint8_t>();
        const auto key  = in.read_bytes(entry.key.size());
        const auto id   = read_peer_id(in);
        const auto n    = in.read_be<uint8_t>();
        if (!what || *what > static_cast<uint8_t>(ServerDirectory::What::Moved) || !key || !id || !n ||
            *n > kMaxEndpoints)
            return;
        entry.what = static_cast<ServerDirectory::What>(*what);
        std::memcpy(entry.key.data(), key->data(), entry.key.size());
        entry.peer = *id;
        for (uint8_t e = 0; e < *n; ++e) {
            const auto at = read_address(in);
            if (!at) return;
            if (is_dialable(*at)) entry.endpoints.push_back(*at);
        }
        entries.push_back(std::move(entry));
    }

    struct Meeting {
        bool                moved = false;
        std::vector<PeerId> here;
        std::vector<Known>  peer;
    };
    std::vector<Meeting> meetings;
    Tell tell;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!running_.load() || !network_server(server)) return;
        const std::vector<ServerDirectory::News> news = directory_.hear(
            server, (*part & kPartFirst) != 0, (*part & kPartLast) != 0, std::move(entries));
        for (const ServerDirectory::News& item : news) {
            tell_watchers(item.key, tell);
            const auto it = registered_.find(item.key);
            // One that is here as well met those here as it came.
            if (it == registered_.end() || item.what == ServerDirectory::What::Gone ||
                it->second.peers.count(item.peer) != 0)
                continue;
            Meeting meeting{item.what == ServerDirectory::What::Moved,
                            {it->second.peers.begin(), it->second.peers.end()}, {}};
            for (Known& known : directory_.under(item.key))
                if (known.id == item.peer) meeting.peer.push_back(std::move(known));
            meetings.push_back(std::move(meeting));
        }
    }
    send_told(tell);
    for (const Meeting& meeting : meetings)
        tell_peers(meeting.moved ? kOpMoved : kOpPeers, meeting.here, meeting.peer);
}

void Rendezvous::tell_of(const std::vector<ServerDirectory::News>& news) {
    Tell tell;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const ServerDirectory::News& item : news) tell_watchers(item.key, tell);
    }
    send_told(tell);
}

void Rendezvous::set_network(std::vector<Server> network) {
    std::vector<PeerId> let_go;
    std::vector<ServerDirectory::News> news;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<NetworkServer> servers;
        for (Server& server : network) {
            NetworkServer next{.id = server.id, .at = std::move(server.at), .backoff = config_.redial};
            if (const NetworkServer* was = network_server(server.id)) {
                next.wanted     = was->wanted;
                next.unanswered = was->unanswered;
            }
            servers.push_back(std::move(next));
        }
        std::swap(servers, servers_of_network_);
        for (const NetworkServer& was : servers) {
            if (network_server(was.id)) continue;
            if (kept_.erase(was.id) != 0 && at_servers_.count(was.id) == 0) {
                leave(was.id);
                let_go.push_back(was.id);
            }
            const std::vector<ServerDirectory::News> gone = directory_.forget(was.id);
            news.insert(news.end(), gone.begin(), gone.end());
        }
    }
    if (!network_) return;  // not attached yet
    tell_of(news);
    for (const PeerId& server : let_go) network_->disconnect(server);
    // One connected before it was of the network is known for a server now.
    for (const PeerId& peer : network_->connected_peers()) {
        bool now = false;
        bool greeted = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            now     = network_server(peer) != nullptr && kept_.count(peer) == 0;
            greeted = servers_.count(peer) != 0;
        }
        if (!now) continue;
        on_connected(peer);
        // Its Hello came before it was one of the network, and comes no more.
        if (greeted) on_hello(peer);
    }
}

void Rendezvous::set_servers(const std::vector<HostAddress>& servers) {
    std::vector<PeerId> let_go;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (servers == config_.servers) return;
        std::vector<ServerDial> dials;
        std::vector<Address>    gone;
        for (size_t i = 0; i < server_dials_.size(); ++i) {
            const bool given = i < config_.servers.size();
            if (!given || std::find(servers.begin(), servers.end(), server_dials_[i].at) != servers.end())
                continue;
            if (server_dials_[i].resolved) gone.push_back(*server_dials_[i].resolved);
        }
        for (const HostAddress& at : servers) {
            const auto was = std::find_if(server_dials_.begin(), server_dials_.end(),
                                          [&](const ServerDial& dial) { return dial.at == at; });
            dials.push_back(was != server_dials_.end() ? *was
                                                       : ServerDial{at, std::nullopt, {}, config_.redial});
        }
        // The chosen of Config::candidates come after those given.
        for (size_t i = config_.servers.size(); i < server_dials_.size(); ++i)
            dials.push_back(server_dials_[i]);
        server_dials_   = std::move(dials);
        config_.servers = servers;
        if (network_ && !gone.empty())
            for (const PeerId& server : at_servers_)
                if (kept_.count(server) == 0) let_go.push_back(server);
    }
    for (const PeerId& server : let_go) {
        if (at_server_address(server)) continue;  // still given: it stays
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (at_servers_.count(server) == 0) continue;  // gone by itself
            leave(server);
        }
        network_->disconnect(server);
    }
}

bool Rendezvous::join(const std::vector<PeerId>& servers) {
    for (const PeerId& server : servers)
        if (servers_.count(server) != 0) return false;
    bool on_its_way = false;
    for (const PeerId& id : servers) {
        NetworkServer* server = network_server(id);
        if (!server) continue;
        if (!server->wanted) server->next = Clock::now();
        server->wanted = true;
        on_its_way     = true;
    }
    return on_its_way;
}

void Rendezvous::on_at(const PeerId& server, ByteView body) {
    if (config_.serve || !is_server(server)) return;
    degitx::ByteReader in(body.as_bytes());
    const uint8_t count = in.read_be<uint8_t>().value_or(0);
    if (count > kMaxPeersPerMessage) return;
    std::lock_guard<std::mutex> lock(mutex_);
    for (uint8_t i = 0; i < count; ++i) {
        const auto id = read_peer_id(in);
        const auto n  = in.read_be<uint8_t>();
        if (!id || !n || *n > kMaxServersAt) return;
        std::vector<PeerId> servers;
        for (uint8_t s = 0; s < *n; ++s) {
            const auto at = read_peer_id(in);
            if (!at) return;
            servers.push_back(*at);
        }
        if (*id == network_->local_id()) continue;
        if (config_.share_a_server) join(servers);
        if (const auto it = unreached_.find(*id); it != unreached_.end())
            it->second.servers = std::move(servers);
    }
}

void Rendezvous::on_peers(const PeerId& server, ByteView body, bool moved) {
    if (!is_server(server)) return;
    degitx::ByteReader in(body.as_bytes());
    struct Told {
        PeerId               id;
        std::vector<Address> endpoints;
    };
    std::vector<Told> told;
    const uint8_t count = in.read_be<uint8_t>().value_or(0);
    for (uint8_t i = 0; i < count && i < kMaxPeersPerMessage; ++i) {
        const auto id = read_peer_id(in);
        const auto n  = in.read_be<uint8_t>();
        if (!id || !n || *n > kMaxEndpoints) return;
        Told peer{*id, {}};
        for (uint8_t e = 0; e < *n; ++e) {
            const auto at = read_address(in);
            if (!at) return;
            if (is_dialable(*at)) peer.endpoints.push_back(*at);
        }
        told.push_back(std::move(peer));
    }

    const std::vector<PeerId> connected = network_->connected_peers();
    const auto wait = moved ? config_.punch_after_move : config_.punch_after;
    const auto now  = Clock::now();
    const Unreached unreached{now + wait, moved, now + wait / 2, now + 3 * wait};
    for (const Told& peer : told) {
        // A peer that moved is dialed whether connected or not: the dial opens
        // this side's NAT to where it is now, which the link to it needs.
        if (peer.id == network_->local_id() || peer.endpoints.empty() ||
            (!moved && std::find(connected.begin(), connected.end(), peer.id) != connected.end()))
            continue;
        DEGITX_LOG_INFO(kLogRendezvous, "Told of {}{} at {}; dialing", peer.id.short_hex(),
                        (moved ? ", moved," : ""),
                        peer.endpoints.front().to_string());
        bool dialed = false;
        if (dial_)
            for (const Address& at : peer.endpoints)
                dialed |= dial_->dial_direct(at, TransportKind::Udp, DialProfile::punch()).has_value();
        if (!dialed) network_->connect(peer.endpoints.front());
        std::lock_guard<std::mutex> lock(mutex_);
        if (moved) {
            unreached_.insert_or_assign(peer.id, unreached);
        } else {
            unreached_.try_emplace(peer.id, unreached);
        }
    }
}

void Rendezvous::on_servers_told(const PeerId& server, ByteView body) {
    if (servers_handlers_.empty() || !is_server(server)) return;
    degitx::ByteReader in(body.as_bytes());
    const uint8_t count = in.read_be<uint8_t>().value_or(0);
    if (count > kMaxServersPerMessage) return;
    std::vector<Address> servers;
    for (uint8_t i = 0; i < count; ++i) {
        const auto at = read_address(in);
        if (!at) return;
        if (is_dialable(*at) && std::find(servers.begin(), servers.end(), *at) == servers.end())
            servers.push_back(*at);
    }
    if (servers.empty()) return;
    DEGITX_LOG_DEBUG(kLogRendezvous, "Server {} told of {} other server(s)", server.short_hex(),
                     servers.size());
    for (const auto& handler : servers_handlers_) handler(server, servers);
}

// ── Over time (the control loop) ────────────────────────────────────────────

async::Task<void> Rendezvous::keep_meeting() {
    while (co_await async::sleep_for(kTick)) {
        const auto now = Clock::now();
        join_unreached(now);
        hand_on_unreached(now);
        refresh(now);
        if (!config_.serve) continue;
        std::vector<ServerDirectory::News> gone;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            gone = directory_.expire(now - config_.keep_shared);
        }
        tell_of(gone);
    }
}

async::Task<void> Rendezvous::keep_servers() {
    do {
        dial_network();
        co_await dial_servers();
    } while (co_await async::sleep_for(kTick));
}

void Rendezvous::dial_afresh() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (ServerDial& server : server_dials_) {
        server.next    = {};
        server.backoff = config_.redial;
    }
    for (NetworkServer& server : servers_of_network_) {
        server.next    = {};
        server.backoff = config_.redial;
    }
}

void Rendezvous::dial_network() {
    const auto now = Clock::now();
    std::vector<std::pair<PeerId, HostAddress>> due;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const bool enough = !config_.serve && kept_.size() >= config_.nearest;
        for (NetworkServer& server : servers_of_network_) {
            if (server.at.empty() || server.id == network_->local_id() || kept_.count(server.id) != 0 ||
                (enough && !server.wanted) || server.next > now)
                continue;
            due.emplace_back(server.id, server.at[server.turn]);
            ++server.unanswered;
            server.turn = (server.turn + 1) % server.at.size();
            if (server.turn != 0) {
                server.next = now + (std::min<std::chrono::milliseconds>)(kNextAddress, config_.redial);
            } else {
                server.next    = now + server.backoff;
                server.backoff = (std::min)(server.backoff * 2, config_.redial_max);
            }
        }
    }
    // All at once, each on its own: the first to answer is the nearest, and a
    // name slow to resolve holds up no other.
    for (auto& [id, at] : due) tasks_->spawn(dial_at(id, std::move(at)));
}

async::Task<void> Rendezvous::dial_at(PeerId id, HostAddress at) {
    const std::optional<Address> resolved = co_await resolve(runtime_->resolver(), at);
    if (!running_.load()) co_return;
    if (!resolved) {
        DEGITX_LOG_WARN(kLogRendezvous, "Cannot resolve server {} at {}", id.short_hex(), at.to_string());
        co_return;
    }
    DEGITX_LOG_DEBUG(kLogRendezvous, "Dialing server {} at {}", id.short_hex(), resolved->to_string());
    network_->connect(*resolved);
}

void Rendezvous::join_unreached(Clock::time_point now) {
    std::vector<PeerId> due;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [peer, unreached] : unreached_)
            if (!unreached.joining && unreached.join <= now && !unreached.servers.empty()) due.push_back(peer);
    }
    for (const PeerId& peer : due) {
        const bool reached = network_->answers(peer);
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = unreached_.find(peer);
        if (it == unreached_.end() || reached) continue;
        it->second.joining = join(it->second.servers);
    }
}

async::Task<void> Rendezvous::choose_servers() {
    std::vector<Key> keys;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        keys = keys_;
    }
    if (config_.candidates.empty() || config_.choose == 0 || keys.empty()) co_return;
    // Config::servers resolved as well, so that one chosen too is dialed once.
    std::vector<Address> given;
    std::vector<Address> candidates;
    do {
        given.clear();
        for (const HostAddress& at : config_.servers)
            if (const auto resolved = co_await resolve(runtime_->resolver(), at)) given.push_back(*resolved);
        for (const HostAddress& at : config_.candidates)
            if (const auto resolved = co_await resolve(runtime_->resolver(), at)) candidates.push_back(*resolved);
        // Not one: offline, most likely.
    } while (candidates.empty() && co_await async::sleep_for(config_.redial));
    if (!running_.load()) co_return;  // cancelled: some may be missing

    std::vector<Address> chosen;
    for (const Key& key : keys)
        for (const Address& at : choose(key, candidates, config_.choose))
            if (std::find(chosen.begin(), chosen.end(), at) == chosen.end()) chosen.push_back(at);
    DEGITX_LOG_INFO(kLogRendezvous, "Chose {} of {} server(s) known", chosen.size(),
                    candidates.size());

    std::lock_guard<std::mutex> lock(mutex_);
    // In place of those an earlier run chose.
    server_dials_.resize(config_.servers.size());
    for (const Address& at : chosen)
        if (std::find(given.begin(), given.end(), at) == given.end())
            server_dials_.push_back(
                ServerDial{HostAddress{at.ip.to_string(), at.port}, at, {}, config_.redial});
    chosen_ = std::move(chosen);
}

async::Task<void> Rendezvous::dial_servers() {
    const auto now = Clock::now();
    std::vector<size_t> due;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (size_t i = 0; i < server_dials_.size(); ++i)
            if (server_dials_[i].next <= now) due.push_back(i);
    }
    if (due.empty()) co_return;
    std::vector<Address> connected;
    for (const PeerInfo& info : network_->peers())
        connected.insert(connected.end(), info.addresses.begin(), info.addresses.end());
    for (const size_t i : due) {
        HostAddress at;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (i >= server_dials_.size()) co_return;  // chosen anew meanwhile
            ServerDial& server = server_dials_[i];
            if (server.resolved && std::find(connected.begin(), connected.end(),
                                             *server.resolved) != connected.end()) {
                server.backoff = config_.redial;
                server.next = now + server.backoff;
                continue;
            }
            server.next = now + server.backoff;
            server.backoff = (std::min)(server.backoff * 2, config_.redial_max);
            at = server.at;
        }
        const std::optional<Address> resolved = co_await resolve(runtime_->resolver(), at);
        if (!running_.load()) co_return;
        if (!resolved) {
            DEGITX_LOG_WARN(kLogRendezvous, "Cannot resolve server {}", at.to_string());
            continue;
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (i < server_dials_.size() && server_dials_[i].at == at) server_dials_[i].resolved = resolved;
        }
        DEGITX_LOG_DEBUG(kLogRendezvous, "Dialing server {} at {}", at.to_string(),
                         resolved->to_string());
        network_->connect(*resolved);
    }
}

void Rendezvous::hand_on_unreached(Clock::time_point now) {
    std::vector<std::pair<PeerId, bool>> due;  // and whether it moved
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = unreached_.begin(); it != unreached_.end();) {
            const Unreached& unreached = it->second;
            // On its way to a server the peer is at: a relay asked for before is
            // refused, and not asked again for a while.
            const bool there = std::any_of(unreached.servers.begin(), unreached.servers.end(),
                                           [&](const PeerId& id) { return servers_.count(id) != 0; });
            if (unreached.due > now || (unreached.joining && !there && unreached.latest > now)) {
                ++it;
                continue;
            }
            due.emplace_back(it->first, it->second.moved);
            it = unreached_.erase(it);
        }
    }
    if (due.empty()) return;
    const std::vector<PeerId> connected = network_->connected_peers();
    auto* relay = services_->get<RelayService>();
    auto* punch = services_->get<HolePunchService>();
    for (const auto& [peer, moved] : due) {
        // Reached: connected — over a link that answers, for one that moved,
        // whose old link may be connected and dead.
        if (moved ? network_->answers(peer)
                  : std::find(connected.begin(), connected.end(), peer) != connected.end())
            continue;
        DEGITX_LOG_INFO(kLogRendezvous, "Peer {} not reached by dialing; {}", peer.short_hex(),
                        (relay ? "relaying" : "punching"));
        // The dials were a punch, timed by the server: a NAT they did not get
        // through most likely maps anew for each destination, where no punch
        // will. A relay is up in a round trip, and punches on over its circuit
        // for a direct link to take its place unseen; a punch first took three
        // rounds of six seconds to give up.
        if (relay ? relay->connect_via_relay(peer).has_value() : punch && punch->punch(peer).has_value())
            ++handed_on_;
    }
}

void Rendezvous::refresh(Clock::time_point now) {
    std::vector<PeerId> servers;
    bool watch = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (now < refresh_at_) return;
        refresh_at_ = now + config_.refresh;
        servers.assign(servers_.begin(), servers_.end());
        // A list changed since is told again: changed more often than a
        // server's budget allows, the last may have been dropped.
        watch = std::exchange(watched_changed_, false);
    }
    for (const PeerId& server : servers) {
        register_keys(server);
        if (watch) send_watch(server, /*even_none=*/true);
    }
}

} // namespace librats
