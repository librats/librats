#include "librats/dht/bep42.h"
#include "librats/core/bytes.h"
#include "librats/util/network_utils.h"

#include <degitx/core/crc.hpp>
#include <degitx/sys/random.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

namespace librats {
namespace dht {

namespace {

// Mask the leading octets of `ip` per BEP 42 (4 for IPv4, 8 for IPv6). Returns the
// number of octets written to `out`.
std::size_t masked_octets(const IpAddress& ip, uint8_t out[8]) {
    static const uint8_t v4_mask[4] = {0x03, 0x0f, 0x3f, 0xff};
    static const uint8_t v6_mask[8] = {0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x7f, 0xff};

    const ByteView b = to_uint8(ip.bytes());
    const std::span<const uint8_t> mask = ip.is_v6() ? std::span<const uint8_t>(v6_mask)
                                                     : std::span<const uint8_t>(v4_mask);
    for (std::size_t i = 0; i < mask.size(); ++i)
        out[i] = static_cast<uint8_t>(b.data()[i] & mask[i]);
    return mask.size();
}

// Compute the 3 deterministic prefix bytes of the BEP 42 id for (ip, seed). Only
// the high 5 bits of prefix[2] are deterministic — the low 3 are random in a real
// id, so they're returned cleared (and masked off again on verify).
void bep42_prefix(const IpAddress& ip, uint8_t seed, uint8_t prefix[3]) {
    uint8_t octets[8];
    const std::size_t num = masked_octets(ip, octets);
    octets[0] |= static_cast<uint8_t>((seed & 0x7) << 5);
    // CRC-32C (Castagnoli), as BEP 42 mandates: libdegitx's crc32c, which follows the
    // usual convention (reflected, init and final XOR 0xFFFFFFFF) the BEP 42 vectors use.
    const uint32_t c = degitx::crc32c(std::as_bytes(std::span{octets, num}));
    prefix[0] = static_cast<uint8_t>((c >> 24) & 0xff);
    prefix[1] = static_cast<uint8_t>((c >> 16) & 0xff);
    prefix[2] = static_cast<uint8_t>((c >> 8) & 0xf8);
}

} // namespace

bool is_public_address(const IpAddress& ip) {
    return network_utils::is_public_ip(ip);
}

NodeId generate_node_id_from_ip(const IpAddress& ip) {
    NodeId id{};
    degitx::sys::secure_random(std::as_writable_bytes(std::span{id}));
    const uint8_t seed = id[19];

    uint8_t prefix[3];
    bep42_prefix(ip, seed, prefix);

    id[0] = prefix[0];
    id[1] = prefix[1];
    id[2] = static_cast<uint8_t>(prefix[2] | (id[2] & 0x7));  // low 3 bits random
    return id;
}

bool verify_node_id_for_ip(const NodeId& id, const IpAddress& ip) {
    if (!is_public_address(ip)) return true;             // can't verify non-public IPs
    uint8_t prefix[3];
    bep42_prefix(ip, id[19], prefix);
    return id[0] == prefix[0]
        && id[1] == prefix[1]
        && (id[2] & 0xf8) == prefix[2];
}

bool verify_node_id_for_ip(const NodeId& id, const std::string& ip) {
    const auto a = IpAddress::parse(ip);
    if (!a) return true;  // unparseable -> don't reject on uncertainty
    return verify_node_id_for_ip(id, *a);
}

bool ip_too_close(const IpAddress& a, const IpAddress& b) noexcept {
    if (a.family() != b.family()) return false;  // different networks, never "close"
    // /24 for IPv4, /64 for IPv6: compare the leading network bytes. The address bytes
    // are in network order, so a plain prefix compare is the CIDR test.
    const std::size_t network_bytes = a.is_v6() ? 8 : 3;
    return std::ranges::equal(a.bytes().first(network_bytes), b.bytes().first(network_bytes));
}

} // namespace dht
} // namespace librats
