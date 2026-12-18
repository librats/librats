#pragma once

/**
 * @file plaintext_security.h
 * @brief Unencrypted "secure channel": exchanges PeerIds, encrypts nothing.
 *
 * Useful for local/testing setups and as the trivial reference implementation
 * of the SecurityProvider/Handshaker/Session contract. The handshake exchanges
 * one message each way carrying the protocol id and the PeerId; the resulting
 * Session is a passthrough. Note the identity here is NOT authenticated (no key
 * proof) — that is the inherent trade-off of running without encryption.
 *
 * The protocol id is still checked (so two apps with different protocol can't
 * cross-connect even unencrypted), but unlike the Noise prologue it is not
 * cryptographically bound — a plaintext peer can claim any protocol. That is
 * acceptable for the plaintext mode's trusted/testing use cases.
 *
 * Handshake message: [proto_len:u16][protocol id][peer id: 32 bytes].
 */

#include "librats/security/handshaker.h"
#include "librats/security/identity.h"

#include <degitx/core/byte_io.hpp>

#include <cstring>
#include <memory>
#include <optional>
#include <string>

namespace librats {

/// Passthrough session: nothing is encrypted and nothing is appended.
class PlaintextSession final : public Session {
public:
    explicit PlaintextSession(PeerId remote) : remote_id_(remote) {}
    size_t overhead() const noexcept override { return 0; }
    void seal(uint64_t /*nonce*/, ByteView /*ad*/, uint8_t* /*data*/,
              size_t /*len*/) const noexcept override {}
    std::optional<size_t> open(uint64_t /*nonce*/, ByteView /*ad*/, uint8_t* /*data*/,
                               size_t len) const noexcept override {
        return len;
    }
    void header_mask(bool /*outbound*/, const uint8_t* /*sample*/,
                     uint8_t* mask) const noexcept override {
        std::memset(mask, 0, 5);
    }
    const PeerId& remote_id() const override { return remote_id_; }
    bool is_secure() const override { return false; }

private:
    PeerId remote_id_;
};

/// One-message-each exchange of [protocol id][PeerId].
class PlaintextHandshaker final : public Handshaker {
public:
    PlaintextHandshaker(PeerId local, bool initiator, std::string proto)
        : local_(local), proto_(std::move(proto)), initiator_(initiator) {}

    bool start(Bytes& out) override {
        if (initiator_) {
            append_message(out); // initiator announces first
        }
        return true;
    }

    Outcome consume(ByteView incoming, Bytes& out) override {
        Outcome oc;
        degitx::ByteReader in(incoming.as_bytes());
        const auto proto_size = in.read_be<uint16_t>();
        const auto proto = proto_size ? in.read_string(*proto_size) : std::nullopt;
        const auto remote = read_peer_id(in);
        // A peer of another protocol is refused like one that makes no sense.
        if (!proto || !remote || *proto != proto_) {
            oc.status = Outcome::Failed;
            return oc;
        }

        if (!initiator_) {
            append_message(out); // responder replies
        }
        oc.status = Outcome::Done;
        oc.remote_id = *remote;
        oc.session = std::make_unique<PlaintextSession>(*remote);
        return oc;
    }

private:
    void append_message(Bytes& out) {
        degitx::append_be(out, static_cast<uint16_t>(proto_.size()));
        out.insert(out.end(), proto_.begin(), proto_.end());
        append_peer_id(out, local_);
    }

    PeerId local_;
    std::string proto_;
    bool initiator_;
};

class PlaintextSecurity final : public SecurityProvider {
public:
    // NOLINTNEXTLINE(modernize-pass-by-value): Identity is trivially copyable; a move copies.
    explicit PlaintextSecurity(const Identity& identity,
                               const std::string& protocol = "librats/1.0")
        : identity_(identity), proto_(protocol_id(protocol)) {}
    std::unique_ptr<Handshaker> create(ConnRole role) override {
        return std::make_unique<PlaintextHandshaker>(identity_.id, role == ConnRole::Outbound,
                                                     proto_);
    }
    const PeerId& local_id() const override { return identity_.id; }

private:
    Identity identity_;
    std::string proto_;
};

} // namespace librats
