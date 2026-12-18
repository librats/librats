#pragma once

/**
 * @file digest.h
 * @brief SHA-1 and SHA-256 digests as librats' byte arrays.
 *
 * The hashes are libdegitx's (`<degitx/crypto/sha1.hpp>`, `sha256.hpp`, with the CPU's SHA
 * instructions where it has them). librats keys peers, info-hashes and DHT ids with
 * `std::array<std::uint8_t, N>` while libdegitx's digests are `std::byte` arrays; this header is
 * only that conversion. Incremental hashing, HMAC and HKDF use libdegitx's classes directly.
 */

#include <degitx/crypto/sha1.hpp>
#include <degitx/crypto/sha256.hpp>

#include <array>
#include <bit>
#include <cstdint>
#include <span>
#include <string_view>

namespace librats {

using Sha1Digest = std::array<std::uint8_t, degitx::crypto::Sha1::kDigestSize>;
using Sha256Digest = std::array<std::uint8_t, degitx::crypto::Sha256::kDigestSize>;

/// A digest of libdegitx's (`std::byte`) as the same bytes in `std::uint8_t`.
template <std::size_t N>
[[nodiscard]] constexpr std::array<std::uint8_t, N>
to_uint8(const std::array<std::byte, N>& digest) noexcept {
    return std::bit_cast<std::array<std::uint8_t, N>>(digest);
}

[[nodiscard]] inline Sha1Digest sha1(std::span<const std::uint8_t> data) noexcept {
    return to_uint8(degitx::crypto::Sha1::hash(std::as_bytes(data)));
}
[[nodiscard]] inline Sha1Digest sha1(std::string_view text) noexcept {
    return to_uint8(degitx::crypto::Sha1::hash(text));
}

[[nodiscard]] inline Sha256Digest sha256(std::span<const std::uint8_t> data) noexcept {
    return to_uint8(degitx::crypto::Sha256::hash(std::as_bytes(data)));
}
[[nodiscard]] inline Sha256Digest sha256(std::string_view text) noexcept {
    return to_uint8(degitx::crypto::Sha256::hash(text));
}

} // namespace librats
