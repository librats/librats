#include "librats/subsystems/message_json.h"
#include "librats/node/node_context.h"
#include "librats/core/log.h"

#include <algorithm>

namespace librats {

void MessageJson::attach(NodeContext& ctx) {
    network_ = &ctx.network;
    network_->on(MessageType::Typed,
        [this](const Peer& peer, ByteView payload) { on_typed(peer.id(), payload); });
}

// ── Registration ────────────────────────────────────────────────────────────

void MessageJson::on(const std::string& type, Handler handler) {
    std::lock_guard<std::mutex> lock(mutex_);
    handlers_[type].push_back({std::move(handler), /*once=*/false});
}

void MessageJson::once(const std::string& type, Handler handler) {
    std::lock_guard<std::mutex> lock(mutex_);
    handlers_[type].push_back({std::move(handler), /*once=*/true});
}

void MessageJson::off(const std::string& type) {
    std::lock_guard<std::mutex> lock(mutex_);
    handlers_.erase(type);
}

// ── Sending ─────────────────────────────────────────────────────────────────

Bytes MessageJson::encode(const std::string& type, const librats::Json& data) {
    const std::string body = data.dump();
    // Sized up front and written in place: reserve() + push_back() + insert() trips GCC 14's
    // -Wfree-nonheap-object at -O2 (a false positive in libstdc++).
    Bytes out(2 + type.size() + body.size());
    out[0] = static_cast<uint8_t>((type.size() >> 8) & 0xFF);
    out[1] = static_cast<uint8_t>(type.size() & 0xFF);
    std::copy(type.begin(), type.end(), out.begin() + 2);
    std::copy(body.begin(), body.end(), out.begin() + 2 + static_cast<std::ptrdiff_t>(type.size()));
    return out;
}

void MessageJson::send(const std::string& type, const librats::Json& data, SendCallback cb) {
    if (!network_) { if (cb) cb(false, "not attached to a network"); return; }

    const Bytes payload = encode(type, data);
    const size_t n = network_->connected_peers().size();
    network_->broadcast(MessageType::Typed, ByteView(payload));
    if (cb) cb(n > 0, n > 0 ? "" : "no connected peers");
}

void MessageJson::send(const PeerId& to, const std::string& type, const librats::Json& data,
                       SendCallback cb) {
    if (!network_) { if (cb) cb(false, "not attached to a network"); return; }

    // A send() to an unknown peer is a safe no-op, so only pay for the directory
    // lookup when the caller actually wants a delivery verdict.
    if (cb) {
        const auto peers = network_->connected_peers();
        if (std::find(peers.begin(), peers.end(), to) == peers.end()) {
            cb(false, "peer not connected");
            return;
        }
    }
    network_->send(to, MessageType::Typed, ByteView(encode(type, data)));
    if (cb) cb(true, "");
}

// ── Receiving (reactor thread) ──────────────────────────────────────────────

void MessageJson::on_typed(const PeerId& from, ByteView payload) {
    const uint8_t* p = payload.data();
    const size_t   n = payload.size();
    if (n < 2) return;

    const size_t type_len = (static_cast<size_t>(p[0]) << 8) | p[1];
    if (2 + type_len > n) return;

    std::string type(reinterpret_cast<const char*>(p + 2), type_len);
    librats::Json data = librats::Json::parse(p + 2 + type_len, p + n, nullptr, /*allow_exceptions=*/false);
    if (data.is_discarded()) {
        DEGITX_LOG_WARN(kLogMessageJson, "Malformed JSON for type '{}' from {}", type,
                        from.short_hex());
        return;
    }

    // Snapshot the handlers under the lock and drop the one-shot ones, then invoke
    // outside the lock so a handler may freely (un)register without deadlocking.
    std::vector<Entry> to_call;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = handlers_.find(type);
        if (it == handlers_.end()) return;
        to_call = it->second;
        auto& vec = it->second;
        vec.erase(std::remove_if(vec.begin(), vec.end(), [](const Entry& e) { return e.once; }), vec.end());
        if (vec.empty()) handlers_.erase(it);
    }

    for (const Entry& e : to_call) {
        try {
            e.handler(from, data);
        } catch (const std::exception& ex) {
            DEGITX_LOG_ERROR(kLogMessageJson, "Handler for '{}' threw: {}", type, ex.what());
        } catch (...) {
            DEGITX_LOG_ERROR(kLogMessageJson, "Handler for '{}' threw an unknown exception", type);
        }
    }
}

} // namespace librats
