#include "librats/peer/peer_id.h"

#include "librats/crypto/digest.h"

#include <degitx/core/encoding.hpp>

#include <algorithm>
#include <cstring>
#include <span>

namespace librats {

PeerId PeerId::from_public_key(const uint8_t* key, size_t len) {
    PeerId id;
    id.bytes_ = sha256(std::span{key, len});
    return id;
}

std::optional<PeerId> PeerId::from_bytes(ByteView raw) {
    if (raw.size() != kSize) {
        return std::nullopt;
    }
    PeerId id;
    std::memcpy(id.bytes_.data(), raw.data(), kSize);
    return id;
}

std::optional<PeerId> PeerId::from_hex(std::string_view hex) {
    if (hex.size() != kSize * 2) {
        return std::nullopt;
    }
    PeerId id;
    if (!degitx::hex_decode_to(hex, std::as_writable_bytes(std::span{id.bytes_}))) {
        return std::nullopt;
    }
    return id;
}

std::string PeerId::to_hex() const {
    return degitx::hex_encode(std::as_bytes(std::span{bytes_}));
}

std::string PeerId::short_hex() const {
    return to_hex().substr(0, 8);
}

bool PeerId::is_zero() const noexcept {
    return std::ranges::all_of(bytes_, [](uint8_t b) { return b == 0; });
}

size_t PeerId::Hash::operator()(const PeerId& id) const noexcept {
    // The bytes are already a uniform hash; fold the first word into size_t.
    size_t h = 0;
    std::memcpy(&h, id.bytes_.data(), sizeof(h));
    return h;
}

} // namespace librats
