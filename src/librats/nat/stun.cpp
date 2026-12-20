/**
 * @file stun.cpp
 * @brief STUN (Session Traversal Utilities for NAT) Protocol Implementation
 * 
 * Implements RFC 5389 - STUN protocol for NAT traversal.
 */

#include "librats/nat/stun.h"
#include "librats/crypto/digest.h"

#include <degitx/async/timeout.hpp>
#include <degitx/core/byte_io.hpp>
#include <degitx/core/crc.hpp>
#include <degitx/crypto/hmac.hpp>
#include <degitx/crypto/sha1.hpp>
#include <degitx/net/udp.hpp>
#include <degitx/sys/random.hpp>

#include <cstring>
#include <algorithm>
#include <bit>
#include <chrono>
#include <span>

namespace librats {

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

// RFC 5389 section 15.1.
static constexpr uint8_t kFamilyIPv4 = 0x01;
static constexpr uint8_t kFamilyIPv6 = 0x02;

// The value of an address attribute (RFC 5389 section 15.1): a zero byte, the family, the port
// and the address. The XOR- attributes carry stun_xor_address() of it in the same form.
static std::vector<uint8_t> encode_address(const Address& addr) {
    std::vector<uint8_t> value{0x00, addr.ip.is_v4() ? kFamilyIPv4 : kFamilyIPv6};
    degitx::append_be<uint16_t>(value, addr.port);
    degitx::append_bytes(value, addr.ip.bytes());
    return value;
}

static std::optional<Address> decode_address(const StunAttribute* attr) {
    if (!attr) return std::nullopt;
    degitx::ByteReader in(std::as_bytes(std::span{attr->value}));
    if (!in.skip(1)) return std::nullopt;  // reserved: ignored, whatever it holds
    const auto family = in.read_be<uint8_t>();
    const auto port   = in.read_be<uint16_t>();
    if (!port || (*family != kFamilyIPv4 && *family != kFamilyIPv6)) return std::nullopt;
    const auto bytes = in.read_bytes(*family == kFamilyIPv4 ? 4 : 16);
    if (!bytes) return std::nullopt;
    const auto address = IpAddress::from_bytes(*bytes);
    if (!address) return std::nullopt;
    return Address{*address, *port};
}

static std::optional<Address> decode_xor_address(const StunMessage& message,
                                                  StunAttributeType type) {
    const auto addr = decode_address(message.find_attribute(type));
    if (!addr) return std::nullopt;
    return stun_xor_address(*addr, message.transaction_id);
}

void StunMessage::add_xor_mapped_address(const Address& addr) {
    add_attribute(StunAttributeType::XorMappedAddress,
                  encode_address(stun_xor_address(addr, transaction_id)));
}

void StunMessage::add_xor_relayed_address(const Address& addr) {
    add_attribute(StunAttributeType::XorRelayedAddress,
                  encode_address(stun_xor_address(addr, transaction_id)));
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
    degitx::write_be<uint32_t>(value.data(), seconds);
    add_attribute(StunAttributeType::Lifetime, value);
}

void StunMessage::add_requested_transport(uint8_t protocol) {
    std::vector<uint8_t> value = {protocol, 0, 0, 0};  // Protocol + 3 reserved bytes
    add_attribute(StunAttributeType::RequestedTransport, value);
}

void StunMessage::add_xor_peer_address(const Address& addr) {
    add_attribute(StunAttributeType::XorPeerAddress,
                  encode_address(stun_xor_address(addr, transaction_id)));
}

void StunMessage::add_data(const std::vector<uint8_t>& data) {
    add_attribute(StunAttributeType::Data, data);
}

void StunMessage::add_channel_number(uint16_t channel) {
    std::vector<uint8_t> value(4);  // the channel and 2 reserved bytes
    degitx::write_be<uint16_t>(value.data(), channel);
    add_attribute(StunAttributeType::ChannelNumber, value);
}

std::optional<Address> StunMessage::get_xor_mapped_address() const {
    return decode_xor_address(*this, StunAttributeType::XorMappedAddress);
}

std::optional<Address> StunMessage::get_mapped_address() const {
    return decode_address(find_attribute(StunAttributeType::MappedAddress));
}

std::optional<Address> StunMessage::get_xor_relayed_address() const {
    return decode_xor_address(*this, StunAttributeType::XorRelayedAddress);
}

std::optional<Address> StunMessage::get_xor_peer_address() const {
    return decode_xor_address(*this, StunAttributeType::XorPeerAddress);
}

std::optional<StunError> StunMessage::get_error() const {
    const StunAttribute* attr = find_attribute(StunAttributeType::ErrorCode);
    if (!attr || attr->value.size() < 4) {
        return std::nullopt;
    }
    
    StunError error;
    uint16_t error_class = attr->value[2] & 0x07;  // the bits above it are reserved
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
    
    return degitx::read_be<uint32_t>(attr->value.data());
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
    degitx::append_be(buffer, static_cast<uint16_t>(type));
    degitx::append_be(buffer, static_cast<uint16_t>(attrs_length));
    degitx::append_be<uint32_t>(buffer, STUN_MAGIC_COOKIE);
    buffer.insert(buffer.end(), transaction_id.begin(), transaction_id.end());
    
    // Attributes
    for (const auto& attr : attributes) {
        degitx::append_be(buffer, static_cast<uint16_t>(attr.type));
        degitx::append_be(buffer, static_cast<uint16_t>(attr.value.size()));
        buffer.insert(buffer.end(), attr.value.begin(), attr.value.end());
        
        // Padding to 4-byte boundary
        buffer.resize(buffer.size() + attr.padded_length() - attr.value.size());
    }
    
    return buffer;
}

std::vector<uint8_t> StunMessage::serialize_with_integrity(const std::string& key) const {
    // First serialize without integrity
    auto buffer = serialize();
    // The length in the header, as it is once `extra` more bytes are appended.
    const auto set_length = [&buffer](size_t extra) {
        degitx::write_be(buffer.data() + 2,
                         static_cast<uint16_t>(buffer.size() - STUN_HEADER_SIZE + extra));
    };
    
    // Add MESSAGE-INTEGRITY attribute
    // Update length to include MESSAGE-INTEGRITY (24 bytes: 4 header + 20 HMAC)
    set_length(24);
    
    // Compute HMAC-SHA1
    const Sha1Digest hmac = to_uint8(degitx::crypto::Hmac<degitx::crypto::Sha1>::compute(
        std::as_bytes(std::span{key.data(), key.size()}), std::as_bytes(std::span{buffer})));
    
    // Add MESSAGE-INTEGRITY attribute
    degitx::append_be(buffer, static_cast<uint16_t>(StunAttributeType::MessageIntegrity));
    degitx::append_be(buffer, static_cast<uint16_t>(hmac.size()));
    buffer.insert(buffer.end(), hmac.begin(), hmac.end());
    
    // Add FINGERPRINT attribute
    set_length(8);
    
    uint32_t crc = degitx::crc32(std::as_bytes(std::span{buffer})) ^ 0x5354554E;
    
    degitx::append_be(buffer, static_cast<uint16_t>(StunAttributeType::Fingerprint));
    degitx::append_be(buffer, uint16_t{4});
    degitx::append_be<uint32_t>(buffer, crc);

    return buffer;
}

bool StunMessage::is_stun_message(ByteView data) {
    // The first two bits are zero, and the magic cookie is in its place.
    return data.size() >= STUN_HEADER_SIZE && (data.data()[0] & 0xC0) == 0 &&
           degitx::read_be<uint32_t>(data.data() + 4) == STUN_MAGIC_COOKIE;
}

std::optional<StunMessage> StunMessage::deserialize(ByteView data) {
    if (!is_stun_message(data)) {
        return std::nullopt;
    }

    StunMessage msg;
    msg.type = static_cast<StunMessageType>(degitx::read_be<uint16_t>(data.data()));
    const auto length = degitx::read_be<uint16_t>(data.data() + 2);
    std::copy_n(data.data() + 8, msg.transaction_id.size(), msg.transaction_id.begin());

    // The attributes are what the length covers; a datagram that goes on past it
    // has nothing more to say.
    const auto body = data.as_bytes().subspan(STUN_HEADER_SIZE);
    if (body.size() < length) {
        return std::nullopt;
    }
    degitx::ByteReader in(body.first(length));
    for (;;) {
        const auto type  = in.read_be<uint16_t>();
        const auto size  = in.read_be<uint16_t>();
        const auto value = size ? in.read_bytes(*size) : std::nullopt;
        if (!type || !value) break;
        msg.attributes.emplace_back(static_cast<StunAttributeType>(*type),
                                    to_uint8(*value).to_bytes());
        // Each is padded to four bytes; the last one's padding may be missing.
        if (!in.skip(msg.attributes.back().padded_length() - *size)) break;
    }

    return msg;
}

// ============================================================================
// Asking a STUN server
// ============================================================================

std::optional<StunAnswer> read_stun_answer(ByteView datagram) {
    // Anyone's datagram: the cookie first, before anything is copied.
    if (!StunMessage::is_stun_message(datagram)) return std::nullopt;

    const std::optional<StunMessage> message = StunMessage::deserialize(datagram);
    if (!message || !message->is_success_response()) return std::nullopt;
    std::optional<Address> seen = message->get_xor_mapped_address();
    if (!seen) seen = message->get_mapped_address();
    if (!seen || !is_dialable(*seen)) return std::nullopt;
    return StunAnswer{message->transaction_id, *seen};
}

degitx::async::Task<Result<Address>> ask_stun(Address server) {
    namespace async = degitx::async;
    namespace net = degitx::net;

    async::EventLoop& loop = co_await async::current_loop();
    DEGITX_CO_TRY_ASSIGN(
        net::UdpSocket socket,
        net::UdpSocket::bind(loop, Address{IpAddress::any(server.ip.family()), 0}));
    const StunMessage request(StunMessageType::BindingRequest);
    const std::vector<uint8_t> datagram = request.serialize();
    for (;;) {
        DEGITX_CO_TRY(co_await socket.send_to(std::as_bytes(std::span(datagram)), server));
        const auto repeat = loop.clock().now() + kStunRepeat;
        for (;;) {
            std::array<std::byte, STUN_MAX_MESSAGE_SIZE> buffer;
            const Result<net::Datagram> received =
                co_await async::with_deadline(socket.receive_from(buffer), repeat);
            if (received == Errc::timed_out) break;
            if (!received) co_return received.error();
            const auto answer = read_stun_answer(to_uint8(std::as_bytes(std::span(buffer))
                                                              .first(received->size)));
            if (answer && answer->transaction_id == request.transaction_id) co_return answer->seen;
        }
    }
}

// ============================================================================
// Utility Functions
// ============================================================================

Address stun_xor_address(const Address& addr,
                          const std::array<uint8_t, STUN_TRANSACTION_ID_SIZE>& transaction_id) {
    // RFC 5389 section 15.2: an IPv4 address is XORed with the magic cookie, an IPv6 one with
    // the cookie followed by the transaction ID; the port with the cookie's upper half.
    const auto port = static_cast<uint16_t>(addr.port ^ (STUN_MAGIC_COOKIE >> 16));
    if (addr.ip.is_v4())
        return Address{IpAddress::v4(addr.ip.v4_value() ^ STUN_MAGIC_COOKIE), port};

    std::array<uint8_t, 16> key{};
    degitx::write_be<uint32_t>(key.data(), STUN_MAGIC_COOKIE);
    std::copy(transaction_id.begin(), transaction_id.end(), key.begin() + 4);
    const ByteView address = to_uint8(addr.ip.bytes());
    for (size_t i = 0; i < key.size(); ++i)
        key[i] = static_cast<uint8_t>(key[i] ^ address.data()[i]);
    return Address{IpAddress::v6(key), port};
}

} // namespace librats
