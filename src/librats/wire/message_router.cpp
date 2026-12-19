#include "librats/wire/message_router.h"

#include "librats/core/log.h"

namespace librats {

uint16_t MessageRouter::channel_id(std::string_view name) {
    // FNV-1a (32-bit) folded to 16 bits — deterministic across nodes/runs.
    uint32_t hash = 2166136261u;
    for (const char c : name) {
        hash ^= static_cast<uint8_t>(c);
        hash *= 16777619u;
    }
    const auto id = static_cast<uint16_t>((hash >> 16) ^ (hash & 0xFFFF));
    return id == 0 ? 1 : id; // reserve 0 for "no channel"
}

void MessageRouter::on_channel(std::string_view name, Handler handler) {
    const uint16_t id = channel_id(name);
    auto existing = channel_names_.find(id);
    if (existing != channel_names_.end() && existing->second != name) {
        DEGITX_LOG_WARN(kLogRouter, "Channel id collision: '{}' and '{}' both hash to {}", name,
                        existing->second, id);
    }
    channel_names_[id] = std::string(name);
    by_channel_[id].add(std::move(handler));
}

void MessageRouter::on_type(MessageType type, Handler handler) {
    on_type(type, [handler = std::move(handler)](const Peer& peer, ByteView payload, Deadline) {
        handler(peer, payload);
    });
}

void MessageRouter::on_type(MessageType type, DeadlineHandler handler) {
    by_type_[static_cast<uint8_t>(type)].add(std::move(handler));
}

bool MessageRouter::dispatch(const Peer& peer, const Frame& frame) const {
    if (frame.header.type == MessageType::App) {
        const auto it = by_channel_.find(frame.header.channel);
        return it != by_channel_.end() && it->second.call(peer, frame.payload);
    }
    const auto type = static_cast<uint8_t>(frame.header.type);
    return by_type_[type].call(peer, frame.payload, frame.deadline);
}

} // namespace librats
