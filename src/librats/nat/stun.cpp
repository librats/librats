/**
 * @file stun.cpp
 * @brief STUN (Session Traversal Utilities for NAT) Protocol Implementation
 * 
 * Implements RFC 5389 - STUN protocol for NAT traversal.
 */

#include "librats/nat/stun.h"
#include "librats/crypto/digest.h"
#include "librats/util/logger.h"
#include "librats/util/network_utils.h"

#include <degitx/core/crc.hpp>
#include <degitx/crypto/hmac.hpp>
#include <degitx/crypto/sha1.hpp>
#include <degitx/sys/random.hpp>

#include <cstring>
#include <algorithm>
#include <bit>
#include <chrono>
#include <span>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

namespace librats {

// ============================================================================
// Logging Macros
// ============================================================================

#define LOG_STUN_DEBUG(msg) LOG_DEBUG("stun", msg)
#define LOG_STUN_INFO(msg) LOG_INFO("stun", msg)
#define LOG_STUN_WARN(msg) LOG_WARN("stun", msg)
#define LOG_STUN_ERROR(msg) LOG_ERROR("stun", msg)

// ============================================================================
// MD5 for long-term credentials (simplified)
// ============================================================================

namespace {

struct MD5Context {
    uint32_t state[4];
    uint64_t count;
    uint8_t buffer[64];
};

void md5_init(MD5Context* ctx) {
    ctx->state[0] = 0x67452301;
    ctx->state[1] = 0xefcdab89;
    ctx->state[2] = 0x98badcfe;
    ctx->state[3] = 0x10325476;
    ctx->count = 0;
}

inline uint32_t md5_f(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); }
inline uint32_t md5_g(uint32_t x, uint32_t y, uint32_t z) { return (x & z) | (y & ~z); }
inline uint32_t md5_h(uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; }
inline uint32_t md5_i(uint32_t x, uint32_t y, uint32_t z) { return y ^ (x | ~z); }

void md5_transform(uint32_t state[4], const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a,
        0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340,
        0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8,
        0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92,
        0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
    };
    static const uint8_t s[64] = {
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    };
    
    uint32_t m[16];
    for (int i = 0; i < 16; i++) {
        m[i] = static_cast<uint32_t>(block[i * 4]) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 8) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 3]) << 24);
    }
    
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    
    for (int i = 0; i < 64; i++) {
        uint32_t f;
        int g;
        if (i < 16) {
            f = md5_f(b, c, d);
            g = i;
        } else if (i < 32) {
            f = md5_g(b, c, d);
            g = (5 * i + 1) % 16;
        } else if (i < 48) {
            f = md5_h(b, c, d);
            g = (3 * i + 5) % 16;
        } else {
            f = md5_i(b, c, d);
            g = (7 * i) % 16;
        }
        
        uint32_t temp = d;
        d = c;
        c = b;
        b = b + std::rotl(a + f + k[i] + m[g], s[i]);
        a = temp;
    }
    
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
}

void md5_update(MD5Context* ctx, const uint8_t* data, size_t len) {
    size_t index = ctx->count % 64;
    ctx->count += len;
    
    size_t i = 0;
    if (index) {
        size_t left = 64 - index;
        if (len < left) {
            memcpy(&ctx->buffer[index], data, len);
            return;
        }
        memcpy(&ctx->buffer[index], data, left);
        md5_transform(ctx->state, ctx->buffer);
        i = left;
    }
    
    while (i + 64 <= len) {
        md5_transform(ctx->state, &data[i]);
        i += 64;
    }
    
    if (i < len) {
        memcpy(ctx->buffer, &data[i], len - i);
    }
}

void md5_final(MD5Context* ctx, uint8_t digest[16]) {
    uint8_t bits[8];
    uint64_t len = ctx->count * 8;
    for (int i = 0; i < 8; i++) {
        bits[i] = static_cast<uint8_t>(len >> (i * 8));
    }
    
    uint8_t pad = 0x80;
    md5_update(ctx, &pad, 1);
    
    while ((ctx->count % 64) != 56) {
        pad = 0x00;
        md5_update(ctx, &pad, 1);
    }
    
    md5_update(ctx, bits, 8);
    
    for (int i = 0; i < 4; i++) {
        digest[i * 4] = static_cast<uint8_t>(ctx->state[i]);
        digest[i * 4 + 1] = static_cast<uint8_t>(ctx->state[i] >> 8);
        digest[i * 4 + 2] = static_cast<uint8_t>(ctx->state[i] >> 16);
        digest[i * 4 + 3] = static_cast<uint8_t>(ctx->state[i] >> 24);
    }
}

} // anonymous namespace

std::vector<uint8_t> stun_compute_long_term_key(const std::string& username,
                                                 const std::string& realm,
                                                 const std::string& password) {
    std::string data = username + ":" + realm + ":" + password;
    
    MD5Context ctx;
    md5_init(&ctx);
    md5_update(&ctx, reinterpret_cast<const uint8_t*>(data.data()), data.size());
    
    std::vector<uint8_t> result(16);
    md5_final(&ctx, result.data());
    return result;
}

// ============================================================================
// StunMessage Implementation
// ============================================================================

void StunMessage::generate_transaction_id() {
    // RFC 5389 §6: "uniformly and randomly chosen", and a guessable one lets an
    // off-path attacker answer the request.
    degitx::sys::secure_random(std::as_writable_bytes(std::span{transaction_id}));
}

StunMessageClass StunMessage::get_class() const {
    uint16_t type_val = static_cast<uint16_t>(type);
    // Class bits are at positions 4 and 8
    uint8_t c0 = (type_val >> 4) & 0x01;
    uint8_t c1 = (type_val >> 8) & 0x01;
    return static_cast<StunMessageClass>((c1 << 1) | c0);
}

StunMethod StunMessage::get_method() const {
    uint16_t type_val = static_cast<uint16_t>(type);
    // Method bits: M0-M3 at bits 0-3, M4-M6 at bits 5-7, M7-M11 at bits 9-13
    uint16_t m0_3 = type_val & 0x000F;
    uint16_t m4_6 = (type_val >> 1) & 0x0070;
    uint16_t m7_11 = (type_val >> 2) & 0x0F80;
    return static_cast<StunMethod>(m0_3 | m4_6 | m7_11);
}

const StunAttribute* StunMessage::find_attribute(StunAttributeType attr_type) const {
    for (const auto& attr : attributes) {
        if (attr.type == attr_type) {
            return &attr;
        }
    }
    return nullptr;
}

void StunMessage::add_attribute(StunAttributeType attr_type, const std::vector<uint8_t>& value) {
    attributes.emplace_back(attr_type, value);
}

void StunMessage::add_xor_mapped_address(const StunMappedAddress& addr) {
    std::vector<uint8_t> value;
    value.push_back(0x00);  // Reserved
    value.push_back(static_cast<uint8_t>(addr.family));
    
    // XOR port with magic cookie high 16 bits
    uint16_t xport = addr.port ^ static_cast<uint16_t>(STUN_MAGIC_COOKIE >> 16);
    value.push_back(static_cast<uint8_t>(xport >> 8));
    value.push_back(static_cast<uint8_t>(xport));
    
    if (addr.family == StunAddressFamily::IPv4) {
        // Parse IPv4 address
        uint32_t ip = 0;
        int a, b, c, d;
        if (sscanf(addr.address.c_str(), "%d.%d.%d.%d", &a, &b, &c, &d) == 4) {
            ip = (static_cast<uint32_t>(a) << 24) | (static_cast<uint32_t>(b) << 16) |
                 (static_cast<uint32_t>(c) << 8) | static_cast<uint32_t>(d);
        }
        
        // XOR with magic cookie
        uint32_t xip = ip ^ STUN_MAGIC_COOKIE;
        value.push_back(static_cast<uint8_t>(xip >> 24));
        value.push_back(static_cast<uint8_t>(xip >> 16));
        value.push_back(static_cast<uint8_t>(xip >> 8));
        value.push_back(static_cast<uint8_t>(xip));
    } else {
        // IPv6: XOR with magic cookie + transaction ID
        struct in6_addr in6;
        if (inet_pton(AF_INET6, addr.address.c_str(), &in6) == 1) {
            uint8_t xor_key[16];
            xor_key[0] = static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 24);
            xor_key[1] = static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 16);
            xor_key[2] = static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 8);
            xor_key[3] = static_cast<uint8_t>(STUN_MAGIC_COOKIE);
            memcpy(&xor_key[4], transaction_id.data(), 12);
            
            for (int i = 0; i < 16; i++) {
                value.push_back(in6.s6_addr[i] ^ xor_key[i]);
            }
        }
    }
    
    add_attribute(StunAttributeType::XorMappedAddress, value);
}

void StunMessage::add_xor_relayed_address(const StunMappedAddress& addr) {
    std::vector<uint8_t> value;
    value.push_back(0x00);  // Reserved
    value.push_back(static_cast<uint8_t>(addr.family));
    
    // XOR port with magic cookie high 16 bits
    uint16_t xport = addr.port ^ static_cast<uint16_t>(STUN_MAGIC_COOKIE >> 16);
    value.push_back(static_cast<uint8_t>(xport >> 8));
    value.push_back(static_cast<uint8_t>(xport));
    
    if (addr.family == StunAddressFamily::IPv4) {
        // Parse IPv4 address
        uint32_t ip = 0;
        int a, b, c, d;
        if (sscanf(addr.address.c_str(), "%d.%d.%d.%d", &a, &b, &c, &d) == 4) {
            ip = (static_cast<uint32_t>(a) << 24) | (static_cast<uint32_t>(b) << 16) |
                 (static_cast<uint32_t>(c) << 8) | static_cast<uint32_t>(d);
        }
        
        // XOR with magic cookie
        uint32_t xip = ip ^ STUN_MAGIC_COOKIE;
        value.push_back(static_cast<uint8_t>(xip >> 24));
        value.push_back(static_cast<uint8_t>(xip >> 16));
        value.push_back(static_cast<uint8_t>(xip >> 8));
        value.push_back(static_cast<uint8_t>(xip));
    } else {
        // IPv6: XOR with magic cookie + transaction ID
        struct in6_addr in6;
        if (inet_pton(AF_INET6, addr.address.c_str(), &in6) == 1) {
            uint8_t xor_key[16];
            xor_key[0] = static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 24);
            xor_key[1] = static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 16);
            xor_key[2] = static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 8);
            xor_key[3] = static_cast<uint8_t>(STUN_MAGIC_COOKIE);
            memcpy(&xor_key[4], transaction_id.data(), 12);
            
            for (int i = 0; i < 16; i++) {
                value.push_back(in6.s6_addr[i] ^ xor_key[i]);
            }
        }
    }
    
    add_attribute(StunAttributeType::XorRelayedAddress, value);
}

void StunMessage::add_error_code(StunErrorCode code, const std::string& reason) {
    std::vector<uint8_t> value;
    uint16_t code_val = static_cast<uint16_t>(code);
    
    value.push_back(0x00);  // Reserved
    value.push_back(0x00);  // Reserved
    value.push_back(static_cast<uint8_t>(code_val / 100));  // Class
    value.push_back(static_cast<uint8_t>(code_val % 100));  // Number
    
    // Add reason phrase
    for (char c : reason) {
        value.push_back(static_cast<uint8_t>(c));
    }
    
    add_attribute(StunAttributeType::ErrorCode, value);
}

void StunMessage::add_username(const std::string& username) {
    std::vector<uint8_t> value(username.begin(), username.end());
    add_attribute(StunAttributeType::Username, value);
}

void StunMessage::add_realm(const std::string& realm) {
    std::vector<uint8_t> value(realm.begin(), realm.end());
    add_attribute(StunAttributeType::Realm, value);
}

void StunMessage::add_nonce(const std::string& nonce) {
    std::vector<uint8_t> value(nonce.begin(), nonce.end());
    add_attribute(StunAttributeType::Nonce, value);
}

void StunMessage::add_software(const std::string& software) {
    std::vector<uint8_t> value(software.begin(), software.end());
    add_attribute(StunAttributeType::Software, value);
}

void StunMessage::add_lifetime(uint32_t seconds) {
    std::vector<uint8_t> value(4);
    value[0] = static_cast<uint8_t>(seconds >> 24);
    value[1] = static_cast<uint8_t>(seconds >> 16);
    value[2] = static_cast<uint8_t>(seconds >> 8);
    value[3] = static_cast<uint8_t>(seconds);
    add_attribute(StunAttributeType::Lifetime, value);
}

void StunMessage::add_requested_transport(uint8_t protocol) {
    std::vector<uint8_t> value = {protocol, 0, 0, 0};  // Protocol + 3 reserved bytes
    add_attribute(StunAttributeType::RequestedTransport, value);
}

void StunMessage::add_xor_peer_address(const StunMappedAddress& addr) {
    // Same encoding as XOR-MAPPED-ADDRESS
    std::vector<uint8_t> value;
    value.push_back(0x00);
    value.push_back(static_cast<uint8_t>(addr.family));
    
    uint16_t xport = addr.port ^ static_cast<uint16_t>(STUN_MAGIC_COOKIE >> 16);
    value.push_back(static_cast<uint8_t>(xport >> 8));
    value.push_back(static_cast<uint8_t>(xport));
    
    if (addr.family == StunAddressFamily::IPv4) {
        uint32_t ip = 0;
        int a, b, c, d;
        if (sscanf(addr.address.c_str(), "%d.%d.%d.%d", &a, &b, &c, &d) == 4) {
            ip = (static_cast<uint32_t>(a) << 24) | (static_cast<uint32_t>(b) << 16) |
                 (static_cast<uint32_t>(c) << 8) | static_cast<uint32_t>(d);
        }
        uint32_t xip = ip ^ STUN_MAGIC_COOKIE;
        value.push_back(static_cast<uint8_t>(xip >> 24));
        value.push_back(static_cast<uint8_t>(xip >> 16));
        value.push_back(static_cast<uint8_t>(xip >> 8));
        value.push_back(static_cast<uint8_t>(xip));
    }
    
    add_attribute(StunAttributeType::XorPeerAddress, value);
}

void StunMessage::add_data(const std::vector<uint8_t>& data) {
    add_attribute(StunAttributeType::Data, data);
}

void StunMessage::add_channel_number(uint16_t channel) {
    std::vector<uint8_t> value = {
        static_cast<uint8_t>(channel >> 8),
        static_cast<uint8_t>(channel),
        0, 0  // Reserved
    };
    add_attribute(StunAttributeType::ChannelNumber, value);
}

std::optional<StunMappedAddress> StunMessage::get_xor_mapped_address() const {
    const StunAttribute* attr = find_attribute(StunAttributeType::XorMappedAddress);
    if (!attr || attr->value.size() < 8) {
        return std::nullopt;
    }
    
    StunMappedAddress addr;
    addr.family = static_cast<StunAddressFamily>(attr->value[1]);
    
    // XOR port
    auto xport = static_cast<uint16_t>((attr->value[2] << 8) | attr->value[3]);
    addr.port = xport ^ static_cast<uint16_t>(STUN_MAGIC_COOKIE >> 16);
    
    if (addr.family == StunAddressFamily::IPv4) {
        if (attr->value.size() < 8) return std::nullopt;
        
        uint32_t xip = (static_cast<uint32_t>(attr->value[4]) << 24) |
                       (static_cast<uint32_t>(attr->value[5]) << 16) |
                       (static_cast<uint32_t>(attr->value[6]) << 8) |
                       static_cast<uint32_t>(attr->value[7]);
        uint32_t ip = xip ^ STUN_MAGIC_COOKIE;
        
        addr.address = std::to_string((ip >> 24) & 0xFF) + "." +
                       std::to_string((ip >> 16) & 0xFF) + "." +
                       std::to_string((ip >> 8) & 0xFF) + "." +
                       std::to_string(ip & 0xFF);
    } else if (addr.family == StunAddressFamily::IPv6) {
        if (attr->value.size() < 20) return std::nullopt;
        
        uint8_t xor_key[16];
        xor_key[0] = static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 24);
        xor_key[1] = static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 16);
        xor_key[2] = static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 8);
        xor_key[3] = static_cast<uint8_t>(STUN_MAGIC_COOKIE);
        memcpy(&xor_key[4], transaction_id.data(), 12);
        
        struct in6_addr in6;
        for (size_t i = 0; i < 16; i++) {
            in6.s6_addr[i] = static_cast<uint8_t>(attr->value[4 + i] ^ xor_key[i]);
        }
        
        char buf[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, &in6, buf, sizeof(buf))) {
            addr.address = buf;
        }
    }
    
    return addr;
}

std::optional<StunMappedAddress> StunMessage::get_mapped_address() const {
    const StunAttribute* attr = find_attribute(StunAttributeType::MappedAddress);
    if (!attr || attr->value.size() < 8) {
        return std::nullopt;
    }
    
    StunMappedAddress addr;
    addr.family = static_cast<StunAddressFamily>(attr->value[1]);
    addr.port = static_cast<uint16_t>((attr->value[2] << 8) | attr->value[3]);
    
    if (addr.family == StunAddressFamily::IPv4) {
        addr.address = std::to_string(attr->value[4]) + "." +
                       std::to_string(attr->value[5]) + "." +
                       std::to_string(attr->value[6]) + "." +
                       std::to_string(attr->value[7]);
    }
    
    return addr;
}

std::optional<StunMappedAddress> StunMessage::get_xor_relayed_address() const {
    const StunAttribute* attr = find_attribute(StunAttributeType::XorRelayedAddress);
    if (!attr) return std::nullopt;
    
    // Same decoding as XOR-MAPPED-ADDRESS
    StunMessage temp = *this;
    temp.attributes.clear();
    temp.attributes.emplace_back(StunAttributeType::XorMappedAddress, attr->value);
    return temp.get_xor_mapped_address();
}

std::optional<StunMappedAddress> StunMessage::get_xor_peer_address() const {
    const StunAttribute* attr = find_attribute(StunAttributeType::XorPeerAddress);
    if (!attr) return std::nullopt;
    
    StunMessage temp = *this;
    temp.attributes.clear();
    temp.attributes.emplace_back(StunAttributeType::XorMappedAddress, attr->value);
    return temp.get_xor_mapped_address();
}

std::optional<StunError> StunMessage::get_error() const {
    const StunAttribute* attr = find_attribute(StunAttributeType::ErrorCode);
    if (!attr || attr->value.size() < 4) {
        return std::nullopt;
    }
    
    StunError error;
    uint16_t error_class = attr->value[2];
    uint16_t error_number = attr->value[3];
    error.code = static_cast<StunErrorCode>(error_class * 100 + error_number);
    
    if (attr->value.size() > 4) {
        error.reason = std::string(attr->value.begin() + 4, attr->value.end());
    }
    
    return error;
}

std::optional<uint32_t> StunMessage::get_lifetime() const {
    const StunAttribute* attr = find_attribute(StunAttributeType::Lifetime);
    if (!attr || attr->value.size() < 4) {
        return std::nullopt;
    }
    
    return (static_cast<uint32_t>(attr->value[0]) << 24) |
           (static_cast<uint32_t>(attr->value[1]) << 16) |
           (static_cast<uint32_t>(attr->value[2]) << 8) |
           static_cast<uint32_t>(attr->value[3]);
}

std::optional<std::vector<uint8_t>> StunMessage::get_data() const {
    const StunAttribute* attr = find_attribute(StunAttributeType::Data);
    if (!attr) return std::nullopt;
    return attr->value;
}

std::optional<std::string> StunMessage::get_realm() const {
    const StunAttribute* attr = find_attribute(StunAttributeType::Realm);
    if (!attr) return std::nullopt;
    return std::string(attr->value.begin(), attr->value.end());
}

std::optional<std::string> StunMessage::get_nonce() const {
    const StunAttribute* attr = find_attribute(StunAttributeType::Nonce);
    if (!attr) return std::nullopt;
    return std::string(attr->value.begin(), attr->value.end());
}

std::vector<uint8_t> StunMessage::serialize() const {
    std::vector<uint8_t> buffer;
    buffer.reserve(STUN_MAX_MESSAGE_SIZE);
    
    // Calculate attributes length
    size_t attrs_length = 0;
    for (const auto& attr : attributes) {
        attrs_length += 4 + attr.padded_length();  // Type(2) + Length(2) + Value(padded)
    }
    
    // Header: Type (2) + Length (2) + Magic Cookie (4) + Transaction ID (12)
    uint16_t type_val = static_cast<uint16_t>(type);
    buffer.push_back(static_cast<uint8_t>(type_val >> 8));
    buffer.push_back(static_cast<uint8_t>(type_val));
    
    buffer.push_back(static_cast<uint8_t>(attrs_length >> 8));
    buffer.push_back(static_cast<uint8_t>(attrs_length));
    
    buffer.push_back(static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 24));
    buffer.push_back(static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 16));
    buffer.push_back(static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 8));
    buffer.push_back(static_cast<uint8_t>(STUN_MAGIC_COOKIE));
    
    buffer.insert(buffer.end(), transaction_id.begin(), transaction_id.end());
    
    // Attributes
    for (const auto& attr : attributes) {
        uint16_t attr_type = static_cast<uint16_t>(attr.type);
        uint16_t attr_length = static_cast<uint16_t>(attr.value.size());
        
        buffer.push_back(static_cast<uint8_t>(attr_type >> 8));
        buffer.push_back(static_cast<uint8_t>(attr_type));
        buffer.push_back(static_cast<uint8_t>(attr_length >> 8));
        buffer.push_back(static_cast<uint8_t>(attr_length));
        
        buffer.insert(buffer.end(), attr.value.begin(), attr.value.end());
        
        // Padding to 4-byte boundary
        size_t padding = attr.padded_length() - attr.value.size();
        for (size_t i = 0; i < padding; i++) {
            buffer.push_back(0x00);
        }
    }
    
    return buffer;
}

std::vector<uint8_t> StunMessage::serialize_with_integrity(const std::string& key) const {
    // First serialize without integrity
    auto buffer = serialize();
    
    // Add MESSAGE-INTEGRITY attribute
    // Update length to include MESSAGE-INTEGRITY (24 bytes: 4 header + 20 HMAC)
    uint16_t new_length = static_cast<uint16_t>(buffer.size() - STUN_HEADER_SIZE + 24);
    buffer[2] = static_cast<uint8_t>(new_length >> 8);
    buffer[3] = static_cast<uint8_t>(new_length);
    
    // Compute HMAC-SHA1
    const Sha1Digest hmac = to_uint8(degitx::crypto::Hmac<degitx::crypto::Sha1>::compute(
        std::as_bytes(std::span{key.data(), key.size()}), std::as_bytes(std::span{buffer})));
    
    // Add MESSAGE-INTEGRITY attribute
    buffer.push_back(0x00);
    buffer.push_back(0x08);  // MESSAGE-INTEGRITY type
    buffer.push_back(0x00);
    buffer.push_back(0x14);  // Length: 20 bytes
    buffer.insert(buffer.end(), hmac.begin(), hmac.end());
    
    // Add FINGERPRINT attribute
    new_length = static_cast<uint16_t>(buffer.size() - STUN_HEADER_SIZE + 8);
    buffer[2] = static_cast<uint8_t>(new_length >> 8);
    buffer[3] = static_cast<uint8_t>(new_length);
    
    uint32_t crc = degitx::crc32(std::as_bytes(std::span{buffer})) ^ 0x5354554E;
    
    buffer.push_back(0x80);
    buffer.push_back(0x28);  // FINGERPRINT type
    buffer.push_back(0x00);
    buffer.push_back(0x04);  // Length: 4 bytes
    buffer.push_back(static_cast<uint8_t>(crc >> 24));
    buffer.push_back(static_cast<uint8_t>(crc >> 16));
    buffer.push_back(static_cast<uint8_t>(crc >> 8));
    buffer.push_back(static_cast<uint8_t>(crc));
    
    // Update final length
    new_length = static_cast<uint16_t>(buffer.size() - STUN_HEADER_SIZE);
    buffer[2] = static_cast<uint8_t>(new_length >> 8);
    buffer[3] = static_cast<uint8_t>(new_length);
    
    return buffer;
}

bool StunMessage::is_stun_message(const std::vector<uint8_t>& data) {
    if (data.size() < STUN_HEADER_SIZE) {
        return false;
    }
    
    // Check first two bits are zero (STUN requirement)
    if ((data[0] & 0xC0) != 0) {
        return false;
    }
    
    // Check magic cookie
    uint32_t cookie = (static_cast<uint32_t>(data[4]) << 24) |
                      (static_cast<uint32_t>(data[5]) << 16) |
                      (static_cast<uint32_t>(data[6]) << 8) |
                      static_cast<uint32_t>(data[7]);
    
    return cookie == STUN_MAGIC_COOKIE;
}

std::optional<StunMessage> StunMessage::deserialize(const std::vector<uint8_t>& data) {
    if (!is_stun_message(data)) {
        return std::nullopt;
    }
    
    StunMessage msg;
    
    // Parse type
    msg.type = static_cast<StunMessageType>(
        (static_cast<uint16_t>(data[0]) << 8) | data[1]);
    
    // Parse length
    const auto length = static_cast<uint16_t>((data[2] << 8) | data[3]);
    
    if (data.size() < STUN_HEADER_SIZE + length) {
        return std::nullopt;
    }
    
    // Parse transaction ID
    std::copy(data.begin() + 8, data.begin() + 20, msg.transaction_id.begin());
    
    // Parse attributes
    size_t offset = STUN_HEADER_SIZE;
    while (offset + 4 <= STUN_HEADER_SIZE + length) {
        const auto attr_type = static_cast<uint16_t>((data[offset] << 8) | data[offset + 1]);
        const auto attr_length = static_cast<uint16_t>((data[offset + 2] << 8) | data[offset + 3]);
        offset += 4;
        
        if (offset + attr_length > data.size()) {
            break;
        }
        
        StunAttribute attr;
        attr.type = static_cast<StunAttributeType>(attr_type);
        attr.value.assign(data.begin() + static_cast<std::ptrdiff_t>(offset),
                          data.begin() + static_cast<std::ptrdiff_t>(offset + attr_length));
        msg.attributes.push_back(std::move(attr));
        
        // Move to next attribute (with padding)
        offset += (attr_length + 3) & ~3;
    }
    
    return msg;
}

// ============================================================================
// StunClient Implementation
// ============================================================================

StunClient::StunClient() = default;

StunClient::StunClient(const StunClientConfig& config) 
    : config_(config) {}

StunClient::~StunClient() = default;

StunClient::StunClient(StunClient&&) noexcept = default;
StunClient& StunClient::operator=(StunClient&&) noexcept = default;

StunResult StunClient::binding_request(const std::string& server, 
                                       uint16_t port,
                                       int timeout_ms) {
    LOG_STUN_INFO("Sending STUN binding request to " << server << ":" << port);
    
    // Create UDP socket
    socket_t sock = create_udp_socket(0);
    if (!is_valid_socket(sock)) {
        LOG_STUN_ERROR("Failed to create UDP socket");
        StunResult result;
        result.error = StunError(StunErrorCode::ServerError, "Failed to create socket");
        return result;
    }
    
    auto result = binding_request_with_socket(sock, server, port, timeout_ms);
    close_socket(sock);
    return result;
}

StunResult StunClient::binding_request_with_socket(socket_t socket,
                                                   const std::string& server,
                                                   uint16_t port,
                                                   int timeout_ms) {
    StunResult result;
    
    if (timeout_ms == 0) {
        timeout_ms = config_.total_timeout_ms;
    }
    
    // Create binding request
    StunMessage request(StunMessageType::BindingRequest);
    if (!config_.software.empty()) {
        request.add_software(config_.software);
    }
    
    auto start_time = std::chrono::steady_clock::now();
    
    auto response = send_request(socket, request, server, port, timeout_ms);
    
    auto end_time = std::chrono::steady_clock::now();
    result.rtt_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time).count());
    
    if (!response) {
        LOG_STUN_WARN("STUN binding request timed out");
        result.error = StunError(StunErrorCode::ServerError, "Request timed out");
        return result;
    }
    
    if (response->is_error_response()) {
        result.error = response->get_error();
        LOG_STUN_WARN("STUN error response: " << static_cast<int>(result.error->code));
        return result;
    }
    
    if (response->is_success_response()) {
        // Try XOR-MAPPED-ADDRESS first (preferred)
        result.mapped_address = response->get_xor_mapped_address();
        
        // Fall back to MAPPED-ADDRESS
        if (!result.mapped_address) {
            result.mapped_address = response->get_mapped_address();
        }
        
        if (result.mapped_address) {
            result.success = true;
            LOG_STUN_INFO("STUN binding success: " << result.mapped_address->to_string() 
                         << " (RTT: " << result.rtt_ms << "ms)");
        } else {
            result.error = StunError(StunErrorCode::ServerError, "No mapped address in response");
        }
    }
    
    return result;
}

std::optional<StunMessage> StunClient::send_request(socket_t socket,
                                                    const StunMessage& request,
                                                    const std::string& server,
                                                    uint16_t port,
                                                    int timeout_ms) {
    auto data = request.serialize();
    
    // RFC 5389 retransmission algorithm
    int rto = config_.rto_ms;
    int total_time = 0;
    
    for (int attempt = 0; attempt <= config_.max_retransmissions; attempt++) {
        if (total_time >= timeout_ms) {
            break;
        }
        
        // Send request
        int sent = send_udp_data(socket, data, server, port);
        if (sent <= 0) {
            LOG_STUN_ERROR("Failed to send STUN request");
            return std::nullopt;
        }
        
        LOG_STUN_DEBUG("Sent STUN request (attempt " << (attempt + 1) << ", RTO: " << rto << "ms)");
        
        // Wait for response with current RTO
        int wait_time = (std::min)(rto, timeout_ms - total_time);
        Address sender;
        
        auto response_data = receive_udp_data(socket, STUN_MAX_MESSAGE_SIZE, sender, wait_time);
        
        total_time += wait_time;
        
        if (!response_data.empty()) {
            auto response = StunMessage::deserialize(response_data);
            if (response && response->transaction_id == request.transaction_id) {
                return response;
            }
            // Wrong transaction ID, continue waiting
        }
        
        // Double RTO for next attempt (RFC 5389)
        rto = (std::min)(rto * 2, 16000);  // Cap at 16 seconds
    }
    
    return std::nullopt;
}

// ============================================================================
// Utility Functions
// ============================================================================

StunMappedAddress stun_xor_address(const StunMappedAddress& addr,
                                   const std::array<uint8_t, STUN_TRANSACTION_ID_SIZE>& transaction_id) {
    StunMappedAddress result = addr;
    result.port ^= static_cast<uint16_t>(STUN_MAGIC_COOKIE >> 16);
    
    if (addr.family == StunAddressFamily::IPv4) {
        uint32_t ip = 0;
        int a, b, c, d;
        if (sscanf(addr.address.c_str(), "%d.%d.%d.%d", &a, &b, &c, &d) == 4) {
            ip = (static_cast<uint32_t>(a) << 24) | (static_cast<uint32_t>(b) << 16) |
                 (static_cast<uint32_t>(c) << 8) | static_cast<uint32_t>(d);
        }
        ip ^= STUN_MAGIC_COOKIE;
        
        result.address = std::to_string((ip >> 24) & 0xFF) + "." +
                         std::to_string((ip >> 16) & 0xFF) + "." +
                         std::to_string((ip >> 8) & 0xFF) + "." +
                         std::to_string(ip & 0xFF);
    } else if (addr.family == StunAddressFamily::IPv6) {
        // RFC 5389 §15.2: the 128-bit address is XORed with the magic cookie followed by
        // the 96-bit transaction ID.
        in6_addr in6{};
        if (inet_pton(AF_INET6, addr.address.c_str(), &in6) == 1) {
            uint8_t xor_key[16];
            xor_key[0] = static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 24);
            xor_key[1] = static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 16);
            xor_key[2] = static_cast<uint8_t>(STUN_MAGIC_COOKIE >> 8);
            xor_key[3] = static_cast<uint8_t>(STUN_MAGIC_COOKIE);
            memcpy(&xor_key[4], transaction_id.data(), 12);
            for (size_t i = 0; i < 16; ++i) {
                in6.s6_addr[i] = static_cast<uint8_t>(in6.s6_addr[i] ^ xor_key[i]);
            }
            char text[INET6_ADDRSTRLEN];
            if (inet_ntop(AF_INET6, &in6, text, sizeof(text)) != nullptr) {
                result.address = text;
            }
        }
    }

    return result;
}

std::vector<std::pair<std::string, uint16_t>> get_public_stun_servers() {
    return {
        {"stun.l.google.com", uint16_t{19302}},
        {"stun1.l.google.com", uint16_t{19302}},
        {"stun2.l.google.com", uint16_t{19302}},
        {"stun3.l.google.com", uint16_t{19302}},
        {"stun4.l.google.com", uint16_t{19302}},
        {"stun.stunprotocol.org", uint16_t{3478}},
        {"stun.voip.blackberry.com", uint16_t{3478}},
        {"stun.sipgate.net", uint16_t{3478}}
    };
}

} // namespace librats
