#include "librats/dht/rpc_manager.h"
#include "librats/dht/krpc.h"
#include "librats/core/log.h"

#include <degitx/sys/random.hpp>

#include <vector>

namespace librats {
namespace dht {

namespace {

// Transaction ids are 2-byte strings on the wire.
std::string txn_to_string(uint16_t t) {
    std::string s(2, '\0');
    s[0] = static_cast<char>((t >> 8) & 0xff);
    s[1] = static_cast<char>(t & 0xff);
    return s;
}

bool string_to_txn(const std::string& s, uint16_t& out) {
    if (s.size() != 2) return false;
    out = static_cast<uint16_t>((static_cast<uint8_t>(s[0]) << 8) | static_cast<uint8_t>(s[1]));
    return true;
}

} // namespace

uint16_t RpcManager::next_txn() {
    // Random, unpredictable transaction ids. A counter is trivially predictable, so an off-path
    // attacker could forge replies to our queries; with a random id it must guess a
    // 16-bit value *and* spoof the exact endpoint we queried (handle_response checks
    // both). The ids come from the OS: a seeded generator's state could be recovered
    // from the ids a node we query sees. pending_ is keyed by txn, so re-draw on the
    // rare collision with an id still in flight — 65536 ids vastly exceed what we ever
    // have outstanding.
    const auto draw = [] { return static_cast<uint16_t>(degitx::sys::secure_random_u64()); };
    for (int i = 0; i < 65536; ++i) {
        const uint16_t t = draw();
        if (pending_.find(t) == pending_.end()) return t;
    }
    return draw();  // table full — unreachable in practice
}

bool RpcManager::invoke(KrpcMessage& msg, const Address& to, const ObserverPtr& obs, TimePoint now) {
    const uint16_t t = next_txn();
    msg.transaction_id = txn_to_string(t);

    const std::vector<uint8_t> data = KrpcProtocol::encode_message(msg);
    if (data.empty()) return false;

    transport_.send(to, data);
    obs->txn_ = t;
    pending_[t] = Pending{obs, to, now};
    DEGITX_LOG_DEBUG(kLogDhtRpc, "→ {} to {} [txn {}]",
                     KrpcProtocol::query_type_to_string(msg.query_type),
                     to.to_string(), t);
    return true;
}

void RpcManager::send_oneshot(KrpcMessage& msg, const Address& to) {
    msg.transaction_id = txn_to_string(next_txn());  // the peer may echo it; we don't track the reply
    const std::vector<uint8_t> data = KrpcProtocol::encode_message(msg);
    if (!data.empty()) {
        transport_.send(to, data);
        DEGITX_LOG_DEBUG(kLogDhtRpc, "→ {} to {} (oneshot)",
                         KrpcProtocol::query_type_to_string(msg.query_type),
                         to.to_string());
    }
}

bool RpcManager::handle_response(const KrpcMessage& msg, const Address& from, TimePoint now) {
    uint16_t t;
    if (!string_to_txn(msg.transaction_id, t)) return false;

    auto it = pending_.find(t);
    if (it == pending_.end()) return false;          // unknown / already resolved
    if (it->second.endpoint != from) {               // anti-spoof: not from whom we queried
        DEGITX_LOG_DEBUG(kLogDhtRpc, "dropped reply [txn {}]: from {} != queried {}", t,
                         from.to_string(), it->second.endpoint.to_string());
        return false;
    }

    const ObserverPtr obs = it->second.obs;          // keep alive across the callback
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - it->second.sent).count();
    const uint16_t rtt = elapsed < 0 ? 0 : (elapsed > 0xfffe ? uint16_t(0xfffe) : uint16_t(elapsed));
    pending_.erase(it);

    if (msg.type == KrpcMessageType::Error) {
        // A peer that explicitly rejected us is alive but refused — a different signal from
        // silence, so log it distinctly even though it drives the same failed-query path.
        DEGITX_LOG_DEBUG(kLogDhtRpc, "<- error from {} [txn {}]: {} {}", from.to_string(), t,
                         static_cast<int>(msg.error_code), msg.error_message);
        obs->on_timeout(now);  // an error is a failed query
    } else {
        // The success half of the → query pair, carrying the round-trip we just measured.
        DEGITX_LOG_DEBUG(kLogDhtRpc, "<- response from {} ({}) [txn {}] {}ms", from.to_string(),
                         short_hex(msg.response_id), t, rtt);
        obs->on_response(msg, rtt, now);
    }
    return true;
}

void RpcManager::tick(TimePoint now) {
    // Collect first (callbacks mutate pending_), and keep the observers alive while we call them.
    std::vector<ObserverPtr> shorts, fulls;
    for (auto& [t, p] : pending_) {
        const auto elapsed = now - p.sent;
        if (elapsed >= kFullTimeout)
            fulls.push_back(p.obs);
        else if (elapsed >= kShortTimeout && !p.obs->has(Observer::kShortTimeout))
            shorts.push_back(p.obs);
    }

    for (auto& o : shorts) o->on_short_timeout(now);          // keeps the pending entry
    for (auto& o : fulls) {
        // Only the *full* timeout is logged (a query truly gave up) — short timeouts just
        // widen the branch factor and fire constantly, so they stay silent.
        DEGITX_LOG_DEBUG(kLogDhtRpc, "timeout {} {}", short_hex(o->id()),
                         o->endpoint().to_string());
        cancel(o.get());
        o->on_timeout(now);
    }
}

void RpcManager::cancel(Observer* obs) {
    if (!obs) return;
    auto it = pending_.find(obs->txn_);
    if (it != pending_.end() && it->second.obs.get() == obs) pending_.erase(it);
}

} // namespace dht
} // namespace librats
