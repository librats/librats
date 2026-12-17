#pragma once

/**
 * @file noise_security.h
 * @brief Noise_XX_25519_ChaChaPoly_SHA256 secure channel with self-certifying ids.
 *
 * Wraps the existing librats::NoiseSession (src/noise.h) behind the
 * SecurityProvider/Handshaker/Session contract. The XX pattern mutually
 * authenticates both static keys, and each side derives the other's PeerId from
 * the static key it proved — so a completed handshake is also identity proof.
 */

#include "librats/security/handshaker.h"
#include "librats/security/identity.h"
#include "librats/util/rats_export.h"

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <string>

namespace librats {

class RATS_API NoiseSecurity final : public SecurityProvider {
public:
    /// @param protocol Application protocol id, bound into the Noise handshake
    ///        prologue. Peers whose protocol differs cannot complete a handshake
    ///        — cross-application isolation, enforced cryptographically (a
    ///        mismatch fails the handshake MAC). By convention "<name>/<version>".
    explicit NoiseSecurity(const Identity& identity, const std::string& protocol = "librats/1.0");
    std::unique_ptr<Handshaker> create(ConnRole role) override;
    const PeerId& local_id() const override { return identity_.id; }

private:
    Identity identity_;
    std::string prologue_; ///< length-prefixed name+version, mixed into every handshake
};

namespace detail {

/// The 5-byte header-protection mask of a datagram whose ciphertext starts with
/// `sample`, under a direction's header key: QUIC's ChaCha20 header protection
/// (RFC 9001 §5.4.4) — counter = the sample's first 4 bytes, nonce = the other 12.
/// Both ends must compute it alike; exposed for its known-answer test.
RATS_API std::array<uint8_t, 5>
header_protection_mask(std::span<const uint8_t, 32> key,
                       std::span<const uint8_t, 16> sample) noexcept;

} // namespace detail
} // namespace librats
