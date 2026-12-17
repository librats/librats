#pragma once

// Typed JSON message exchange over PeerNetwork.
//
// An application names a message *type* (a string) and exchanges degitx::json documents with
// peers, without caring about framing or channels. Attach it like any subsystem and reach it
// later through node.json() (or subsystem<MessageJson>()):
//
//   namespace json = degitx::json;
//   node.add_subsystem(std::make_unique<MessageJson>());
//   node.json()->on("chat", [](const PeerId& from, const json::Value& data) {
//       std::string_view text = data.value("text", "");
//   });
//   node.start();
//   node.json()->send(peer_id, "chat", json::Value{{"text", "hi"}});
//
// A struct with DEGITX_JSON_FIELDS goes through json::to_value(chat) on the way out and
// json::from_value<Chat>(data) on the way in, which says what is wrong with a bad message.
//
// Two deliberate properties:
//   - the sender is the *authenticated* PeerId from the handshake, not a self-reported field in
//     the payload (which could be spoofed);
//   - no JSON envelope on the wire, only [type][payload], encrypted by the transport like
//     everything else.
//
// Wire format (MessageType::Typed payload):
//   [type_len:u16 big-endian][type bytes][JSON text, compact]
// A payload that is not valid JSON (RFC 8259, unique keys, at most 512 levels deep) is dropped
// with a warning.
//
// Handlers run on a reactor thread; do not block in them. Registration is thread-safe and may
// happen before or after start().

#include "librats/core/bytes.h"
#include "librats/node/peer_network.h"
#include "librats/peer/peer_id.h"
#include "librats/util/rats_export.h"

#include <degitx/json/value.hpp>

#include <cstddef>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace librats {

class RATS_API MessageJson final : public Subsystem {
public:
    /// The longest type name the wire can carry.
    static constexpr std::size_t kMaxTypeSize = 0xFFFF;

    /// `data` is valid only during the call: it lives in a buffer of the receiving reactor.
    /// Copy what you keep (a copy allocates normally).
    using Handler = std::function<void(const PeerId& from, const degitx::json::Value& data)>;

    /// Registers a handler for `type`. Additive: every handler registered for a type fires, in
    /// registration order, for each message of that type.
    void on(const std::string& type, Handler handler);

    /// Like on(), but the handler is removed right after it fires once.
    void once(const std::string& type, Handler handler);

    /// Removes every handler registered for `type`.
    void off(const std::string& type);

    /// Sends `data` of `type` to one peer. The answer is Node::send()'s: false when the peer is
    /// not connected or its send queue is past the high-water mark (the message is queued
    /// then; wait for on_peer_writable). Also false, with nothing sent, before attach() and
    /// for a type longer than kMaxTypeSize.
    bool send(const PeerId& to, std::string_view type, const degitx::json::Value& data);

    /// Sends `data` of `type` to every connected peer. The answer is Node::broadcast()'s:
    /// whether every one of them still has room. False, with nothing sent, before attach() and
    /// for a type longer than kMaxTypeSize.
    bool broadcast(std::string_view type, const degitx::json::Value& data);

    // Subsystem: no thread of its own, purely event-driven.
    void attach(NodeContext& ctx) override;
    Status start() override { return {}; }
    void stop() override {}

private:
    struct Entry {
        Handler handler;
        bool once = false;
    };

    void on_typed(const PeerId& from, ByteView payload);

    PeerNetwork* network_ = nullptr;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, std::vector<Entry>> handlers_;
};

} // namespace librats
