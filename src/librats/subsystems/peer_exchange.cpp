#include "librats/subsystems/peer_exchange.h"
#include "librats/node/node_context.h"
#include "librats/subsystems/hole_punch_service.h"
#include "librats/wire/address_codec.h"
#include "librats/core/log.h"
#include "librats/util/network_utils.h"

#include <degitx/core/byte_io.hpp>

#include <algorithm>
#include <unordered_set>

namespace librats {

namespace {

constexpr uint8_t kVersion  = 1;  // peer IPs are raw address bytes (4/16), not text
constexpr uint8_t kRequest  = 0;
constexpr uint8_t kResponse = 1;

constexpr size_t kRequestSize = 4;  // ver + op + u16 max

/// A response's entry: { [u8 ip_len][ip][u16 port][32B peer_id] }.
void put_entry(Bytes& out, const Address& addr, const PeerId& id) {
    append_address(out, addr);
    const auto& id_bytes = id.bytes();
    out.insert(out.end(), id_bytes.begin(), id_bytes.end());
}

} // namespace

PeerExchange::PeerExchange() : PeerExchange(Config()) {}
PeerExchange::PeerExchange(Config config) : config_(std::move(config)) {}
PeerExchange::~PeerExchange() { stop(); }

void PeerExchange::attach(NodeContext& ctx) {
    network_  = &ctx.network;
    services_ = &ctx.services;   // both references outlive every subsystem
    network_->on(MessageType::Pex,
                         [this](const Peer& peer, ByteView payload) { handle(peer, payload); });
    network_->on_peer_connected([this](const Peer& peer) { on_connected(peer); });
    // The request may have gone on the link that lost.
    network_->on_peer_rerouted([this](const Peer& peer) { on_connected(peer); });
    network_->on_peer_disconnected([this](const PeerId& peer, CloseReason) {
        std::lock_guard<std::mutex> lock(mutex_);
        introduced_.erase(peer);  // a peer that comes back is joining again
    });
    network_->on_dial_failed([this](const Address& addr) { on_dial_failed(addr); });
}

Status PeerExchange::start() {
    // Resolved here rather than in attach(): HolePunch may be attached after us, and
    // every attach() runs before any start(). Stored before running_ goes true, so a
    // dial failure arriving on a reactor thread never sees a half-initialised state.
    punch_.store(config_.punch_on_dial_failure && services_
                     ? services_->get<HolePunchService>()
                     : nullptr);
    running_.store(true);
    return {};
}

void PeerExchange::stop() {
    running_.store(false);
    punch_.store(nullptr);
    std::lock_guard<std::mutex> lock(mutex_);
    pending_dials_.clear();
    introduced_.clear();
}

// ── Outgoing request (on connect) ────────────────────────────────────────────

void PeerExchange::on_connected(const Peer& peer) {
    if (!running_.load() || !config_.request_on_connect) return;
    const uint16_t max = static_cast<uint16_t>(std::min<size_t>(config_.request_max, 0xFFFF));

    uint8_t req[kRequestSize] = {kVersion, kRequest};
    degitx::store_be(req + 2, max);
    network_->send(peer.id(), MessageType::Pex, ByteView(req, kRequestSize));
}

// ── Inbound dispatch ─────────────────────────────────────────────────────────

void PeerExchange::handle(const Peer& peer, ByteView payload) {
    if (!running_.load() || payload.size() < 2) return;
    if (payload.data()[0] != kVersion) return;                // unknown version → ignore

    const uint8_t op = payload.data()[1];
    const ByteView body(payload.data() + 2, payload.size() - 2);
    if (op == kRequest) {
        if (body.size() < 2) return;
        handle_request(peer, degitx::load_be<uint16_t>(body.data()));
    } else if (op == kResponse) {
        handle_response(body);
    }
}

void PeerExchange::handle_request(const Peer& requester, uint16_t max) {
    const size_t limit = std::min<size_t>(max, config_.max_addresses_per_response);
    if (limit == 0) return;
    const PeerId& self = network_->local_id();
    const std::vector<PeerInfo> peers = network_->peers();

    Bytes out;
    out.push_back(kVersion);
    out.push_back(kResponse);
    const size_t count_pos = out.size();
    degitx::append_be(out, uint16_t{0});  // count placeholder, back-patched below

    std::vector<PeerId> listed;
    for (const PeerInfo& p : peers) {
        if (listed.size() >= limit) break;
        if (p.id == requester.id() || p.id == self) continue;  // not the asker, not us
        const Address* addr = pick_shareable(p.addresses);
        if (!addr) continue;
        put_entry(out, *addr, p.id);
        listed.push_back(p.id);
    }
    if (config_.introduce_requesters) introduce(requester.id(), peers, listed);
    if (listed.empty()) return;  // nothing worth sending

    degitx::store_be(out.data() + count_pos, static_cast<uint16_t>(listed.size()));
    network_->send(requester.id(), MessageType::Pex, ByteView(out));
}

void PeerExchange::introduce(const PeerId& peer, const std::vector<PeerInfo>& peers,
                             const std::vector<PeerId>& listed) {
    const Address* addr = nullptr;
    for (const PeerInfo& p : peers) {
        if (p.id == peer) addr = pick_shareable(p.addresses);
    }
    // Not dialable (its identify still on the way, or it does not listen): the others
    // could not reach it from a name alone. It reaches them from our answer instead.
    if (!addr) return;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!introduced_.insert(peer).second) return;  // once per connection
    }

    Bytes out;
    out.push_back(kVersion);
    out.push_back(kResponse);
    degitx::append_be(out, uint16_t{1});
    put_entry(out, *addr, peer);
    for (const PeerInfo& p : peers) {
        // Those it was told of dial it themselves: told of it too, they would dial
        // back, and two links race where one would do.
        if (p.id == peer || std::find(listed.begin(), listed.end(), p.id) != listed.end())
            continue;
        network_->send(p.id, MessageType::Pex, ByteView(out));
    }
}

void PeerExchange::handle_response(ByteView body) {
    // Bounds-checked: any short read aborts the whole response.
    degitx::ByteReader in(body.as_bytes());
    const auto count = in.read_be<uint16_t>();
    if (!count) return;

    const PeerId self = network_->local_id();
    std::unordered_set<PeerId, PeerId::Hash> connected;
    for (const PeerId& id : network_->connected_peers()) connected.insert(id);

    // Already at the size the application asked for: read the response no further.
    // The sample is a snapshot anyway — when a peer drops, the next connect asks again.
    if (config_.peer_target && connected.size() >= config_.peer_target) return;

    size_t dialed = 0;
    for (uint16_t i = 0; i < *count; ++i) {
        if (dialed >= config_.max_addresses_per_response) break;  // bound receiver work

        const auto addr  = read_address(in);
        const auto id_in = in.read_bytes(PeerId::kSize);
        if (!addr || !id_in) return;  // malformed
        const auto id = PeerId::from_bytes(to_uint8(*id_in));

        if (!id || *id == self || connected.count(*id)) continue;     // us / already linked
        if (!is_dialable(*addr)) continue;
        if (!should_dial(*addr)) continue;                             // cooldown / dedup

        DEGITX_LOG_DEBUG(kLogPex, "Discovered peer {} at {}; dialing", id->short_hex(),
                         addr->to_string());
        remember_dial(*addr, *id);   // before connect(): the verdict is asynchronous
        network_->connect(*addr);
        ++dialed;
    }
}

// ── Punch fallback ───────────────────────────────────────────────────────────

void PeerExchange::on_dial_failed(const Address& address) {
    if (!running_.load()) return;
    HolePunchService* punch = punch_.load();
    if (!punch) return;   // no HolePunch attached, or the fallback is off

    PeerId target;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = pending_dials_.find(address);
        // Not one of ours (ReconnectionService and the app dial too), or too old to
        // still be attributable to a peer id.
        if (it == pending_dials_.end()) return;
        const auto age = std::chrono::steady_clock::now() - it->second.started;
        target = it->second.id;
        pending_dials_.erase(it);
        if (age > config_.punch_window) return;
    }

    DEGITX_LOG_DEBUG(kLogPex, "Peer {} would not dial at {}; asking for a hole punch",
                     target.short_hex(), address.to_string());
    if (Status punching = punch->punch(target); !punching)
        DEGITX_LOG_DEBUG(kLogPex, "No punch to {}: {}", target.short_hex(),
                         punching.error().message());
}

void PeerExchange::remember_dial(const Address& addr, const PeerId& id) {
    if (!config_.punch_on_dial_failure) return;
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(mutex_);

    // A dial that neither failed nor was reported leaves its entry behind, so the
    // window is also what bounds the map in steady state; the cap is the backstop.
    for (auto it = pending_dials_.begin(); it != pending_dials_.end();) {
        if (now - it->second.started > config_.punch_window) it = pending_dials_.erase(it);
        else ++it;
    }
    if (pending_dials_.size() >= config_.max_pending_dials) return;  // best-effort

    pending_dials_[addr] = PendingDial{id, now};
}

// ── Helpers ──────────────────────────────────────────────────────────────────

const Address* PeerExchange::pick_shareable(const std::vector<Address>& addrs) const {
    for (const Address& a : addrs) {
        if (!is_dialable(a)) continue;
        if (config_.public_only && !network_utils::is_public_ip(a.ip)) continue;
        return &a;
    }
    return nullptr;
}

bool PeerExchange::should_dial(const Address& addr) {
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(mutex_);

    // Drop expired entries so the set stays bounded and old failures can be retried.
    for (auto it = recent_dials_.begin(); it != recent_dials_.end();) {
        if (now - it->second > config_.dial_cooldown) it = recent_dials_.erase(it);
        else ++it;
    }
    if (recent_dials_.size() >= config_.max_recent_dials) return false;  // overloaded → back off

    auto [it, inserted] = recent_dials_.emplace(addr, now);
    return inserted;  // false ⇒ dialed within the cooldown window
}

} // namespace librats
