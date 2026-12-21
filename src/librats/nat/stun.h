#pragma once

/**
 * @file stun.h
 * @brief STUN (RFC 5389) Binding requests: where a server sees this host.
 *
 * Only the Binding method is implemented — the request, and the mapped address
 * in its answer — which is what learning a public address and port takes.
 */

#include "librats/core/address.h"
#include "librats/core/bytes.h"
#include "librats/core/result.h"

#include <degitx/async/task.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace librats {

// ============================================================================
// STUN Constants (RFC 5389)
// ============================================================================

/// STUN Magic Cookie (fixed value per RFC 5389)
constexpr uint32_t STUN_MAGIC_COOKIE = 0x2112A442;

/// STUN header size in bytes
constexpr size_t STUN_HEADER_SIZE = 20;

/// STUN transaction ID size in bytes
constexpr size_t STUN_TRANSACTION_ID_SIZE = 12;

/// Maximum STUN message size (RFC 5389 recommends path MTU, typically ~1500)
constexpr size_t STUN_MAX_MESSAGE_SIZE = 1500;

/// A request unanswered this long is sent again (RFC 5389's first interval).
constexpr std::chrono::milliseconds kStunRepeat{500};

// ============================================================================
// STUN messages (RFC 5389): what a Binding request and its answer need
// ============================================================================

/**
 * STUN message class (2 bits)
 */
enum class StunMessageClass : uint8_t {
    Request         = 0x00,
    Indication      = 0x01,
    SuccessResponse = 0x02,
    ErrorResponse   = 0x03
};

/**
 * Message type (method + class) of the Binding method, the only one used here
 */
enum class StunMessageType : uint16_t {
    BindingRequest         = 0x0001,
    BindingIndication      = 0x0011,
    BindingSuccessResponse = 0x0101,
    BindingErrorResponse   = 0x0111,
};

/**
 * Attribute types read or written here (RFC 5389 section 15). A message may carry
 * others: deserialize() keeps them with their numeric type.
 */
enum class StunAttributeType : uint16_t {
    MappedAddress    = 0x0001,
    XorMappedAddress = 0x0020,
    Software         = 0x8022,
};

/**
 * STUN attribute base class
 */
struct StunAttribute {
    StunAttributeType type;
    std::vector<uint8_t> value;
    
    StunAttribute() : type(StunAttributeType::MappedAddress) {}
    StunAttribute(StunAttributeType t, const std::vector<uint8_t>& v) : type(t), value(v) {}
    
    size_t padded_length() const {
        // STUN attributes are padded to 4-byte boundary
        return (value.size() + 3) & ~static_cast<size_t>(3);
    }
};

/**
 * STUN message structure
 */
struct StunMessage {
    StunMessageType type;
    std::array<uint8_t, STUN_TRANSACTION_ID_SIZE> transaction_id;
    std::vector<StunAttribute> attributes;
    
    StunMessage() : type(StunMessageType::BindingRequest) {
        transaction_id.fill(0);
    }
    
    explicit StunMessage(StunMessageType t) : type(t) {
        generate_transaction_id();
    }
    
    /// Generate random transaction ID
    void generate_transaction_id();
    
    /// Get message class from type
    StunMessageClass get_class() const;
    
    /// Check if this is a request
    bool is_request() const { return get_class() == StunMessageClass::Request; }
    
    /// Check if this is a success response
    bool is_success_response() const { return get_class() == StunMessageClass::SuccessResponse; }
    
    /// Find attribute by type
    const StunAttribute* find_attribute(StunAttributeType attr_type) const;
    
    /// Add an attribute
    void add_attribute(StunAttributeType attr_type, const std::vector<uint8_t>& value);
    
    /// Add XOR-MAPPED-ADDRESS attribute
    void add_xor_mapped_address(const Address& addr);
    
    /// Add SOFTWARE attribute
    void add_software(const std::string& software);
    
    /// Parse XOR-MAPPED-ADDRESS from attributes
    std::optional<Address> get_xor_mapped_address() const;
    
    /// Parse MAPPED-ADDRESS from attributes (the plain form some servers send)
    std::optional<Address> get_mapped_address() const;
    
    /// Serialize message to bytes
    std::vector<uint8_t> serialize() const;
    
    /// Deserialize message from bytes
    static std::optional<StunMessage> deserialize(ByteView data);
    
    /// Check if data looks like a STUN message
    static bool is_stun_message(ByteView data);
};

// ============================================================================
// Asking a STUN server
// ============================================================================

/// The answer to a Binding request: where the server saw it come from.
struct StunAnswer {
    std::array<uint8_t, STUN_TRANSACTION_ID_SIZE> transaction_id{};  ///< the request's
    Address seen;
};

/// The answer in a datagram that may be anyone's; nothing for any other.
std::optional<StunAnswer> read_stun_answer(ByteView datagram);

/// Where `server` sees a socket made for the question. Its port says nothing about
/// another socket, so this is for the IP (ReflexiveAddressService is for the port).
/// Asks again until answered: give it a time with async::with_timeout.
degitx::async::Task<Result<Address>> ask_stun(Address server);

// ============================================================================
// STUN Utility Functions
// ============================================================================

/**
 * XOR an address with the magic cookie and transaction ID
 * Used for XOR-MAPPED-ADDRESS encoding/decoding
 */
Address stun_xor_address(const Address& addr,
                                   const std::array<uint8_t, STUN_TRANSACTION_ID_SIZE>& transaction_id);

} // namespace librats
