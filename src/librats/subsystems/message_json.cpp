#include "librats/subsystems/message_json.h"

#include "librats/core/log.h"
#include "librats/node/node_context.h"
#include "librats/peer/peer.h"

#include <degitx/core/arena.hpp>
#include <degitx/json/parse.hpp>
#include <degitx/json/writer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace librats {

namespace json = degitx::json;

namespace {

// [type_len:u16][type][JSON text], built in one string so it goes out without a copy.
std::string encode(std::string_view type, const json::Value& data) {
    std::string out;
    out.push_back(static_cast<char>((type.size() >> 8) & 0xFF));
    out.push_back(static_cast<char>(type.size() & 0xFF));
    out.append(type);
    json::write(out, data);
    return out;
}

} // namespace

void MessageJson::attach(NodeContext& ctx) {
    network_ = &ctx.network;
    network_->on(MessageType::Typed,
                 [this](const Peer& peer, ByteView payload) { on_typed(peer.id(), payload); });
}

// ── Registration ────────────────────────────────────────────────────────────

void MessageJson::on(const std::string& type, Handler handler) {
    const std::lock_guard lock(mutex_);
    handlers_[type].push_back({.handler = std::move(handler), .once = false});
}

void MessageJson::once(const std::string& type, Handler handler) {
    const std::lock_guard lock(mutex_);
    handlers_[type].push_back({.handler = std::move(handler), .once = true});
}

void MessageJson::off(const std::string& type) {
    const std::lock_guard lock(mutex_);
    handlers_.erase(type);
}

// ── Sending ─────────────────────────────────────────────────────────────────

bool MessageJson::send(const PeerId& to, std::string_view type, const json::Value& data) {
    if (network_ == nullptr || type.size() > kMaxTypeSize) {
        return false;
    }
    return network_->send(to, MessageType::Typed, ByteView(encode(type, data)));
}

bool MessageJson::broadcast(std::string_view type, const json::Value& data) {
    if (network_ == nullptr || type.size() > kMaxTypeSize) {
        return false;
    }
    return network_->broadcast(MessageType::Typed, ByteView(encode(type, data)));
}

// ── Receiving (reactor thread) ──────────────────────────────────────────────

void MessageJson::on_typed(const PeerId& from, ByteView payload) {
    if (payload.size() < 2) {
        return;
    }
    const std::size_t type_size =
        (static_cast<std::size_t>(payload.data()[0]) << 8) | payload.data()[1];
    if (2 + type_size > payload.size()) {
        return;
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): bytes viewed as text
    const auto* text = reinterpret_cast<const char*>(payload.data());
    const std::string type(text + 2, type_size);

    // A message usually fits in the stack buffer, so parsing it allocates nothing.
    std::array<std::byte, 4096> buffer; // NOLINT(cppcoreguidelines-pro-type-member-init)
    degitx::MonotonicArena arena(buffer);
    const auto data = json::parse(
        std::string_view(text + 2 + type_size, payload.size() - 2 - type_size), {}, &arena);
    if (!data) {
        DEGITX_LOG_WARN(kLogMessageJson, "Dropped a '{}' message from {}: {}", type,
                        from.short_hex(), data.error().message());
        return;
    }

    // Snapshot the handlers under the lock and drop the one-shot ones, then call them outside
    // the lock so a handler may (un)register without deadlocking.
    std::vector<Entry> to_call;
    {
        const std::lock_guard lock(mutex_);
        const auto it = handlers_.find(type);
        if (it == handlers_.end()) {
            return;
        }
        to_call = it->second;
        std::erase_if(it->second, [](const Entry& e) { return e.once; });
        if (it->second.empty()) {
            handlers_.erase(it);
        }
    }

    for (const Entry& e : to_call) {
        // librats throws nothing, but a handler is the application's code.
        try {
            e.handler(from, *data);
        } catch (const std::exception& ex) {
            DEGITX_LOG_ERROR(kLogMessageJson, "Handler for '{}' threw: {}", type, ex.what());
        } catch (...) {
            DEGITX_LOG_ERROR(kLogMessageJson, "Handler for '{}' threw an unknown exception", type);
        }
    }
}

} // namespace librats
