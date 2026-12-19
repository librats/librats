#pragma once

/**
 * @file stun.h
 * @brief STUN (Session Traversal Utilities for NAT) Protocol Implementation
 * 
 * Implements RFC 5389 - STUN protocol for NAT traversal.
 * Provides functionality to discover public IP address and port mappings.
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

/// Default STUN port
constexpr uint16_t STUN_DEFAULT_PORT = 3478;

/// STUN over TLS default port
constexpr uint16_t STUNS_DEFAULT_PORT = 5349;

/// Maximum STUN message size (RFC 5389 recommends path MTU, typically ~1500)
constexpr size_t STUN_MAX_MESSAGE_SIZE = 1500;

/// A request unanswered this long is sent again (RFC 5389's first interval).
constexpr std::chrono::milliseconds kStunRepeat{500};

// ============================================================================
// STUN Message Types (RFC 5389 Section 6)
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
 * STUN method (12 bits, only Binding is defined in RFC 5389)
 */
enum class StunMethod : uint16_t {
    Binding = 0x001,
    // TURN methods (RFC 5766)
    Allocate = 0x003,
    Refresh = 0x004,
    Send = 0x006,
    Data = 0x007,
    CreatePermission = 0x008,
    ChannelBind = 0x009
};

/**
 * Combined STUN message type (method + class)
 */
enum class StunMessageType : uint16_t {
    // Binding
    BindingRequest         = 0x0001,
    BindingIndication      = 0x0011,
    BindingSuccessResponse = 0x0101,
    BindingErrorResponse   = 0x0111,
    
    // TURN Allocate
    AllocateRequest         = 0x0003,
    AllocateSuccessResponse = 0x0103,
    AllocateErrorResponse   = 0x0113,
    
    // TURN Refresh
    RefreshRequest         = 0x0004,
    RefreshSuccessResponse = 0x0104,
    RefreshErrorResponse   = 0x0114,
    
    // TURN Send/Data
    SendIndication = 0x0016,
    DataIndication = 0x0017,
    
    // TURN CreatePermission
    CreatePermissionRequest         = 0x0008,
    CreatePermissionSuccessResponse = 0x0108,
    CreatePermissionErrorResponse   = 0x0118,
    
    // TURN ChannelBind
    ChannelBindRequest         = 0x0009,
    ChannelBindSuccessResponse = 0x0109,
    ChannelBindErrorResponse   = 0x0119
};

// ============================================================================
// STUN Attribute Types (RFC 5389 Section 15)
// ============================================================================

enum class StunAttributeType : uint16_t {
    // Comprehension-required (0x0000-0x7FFF)
    MappedAddress     = 0x0001,
    Username          = 0x0006,
    MessageIntegrity  = 0x0008,
    ErrorCode         = 0x0009,
    UnknownAttributes = 0x000A,
    Realm             = 0x0014,
    Nonce             = 0x0015,
    XorMappedAddress  = 0x0020,
    
    // TURN attributes (RFC 5766)
    ChannelNumber     = 0x000C,
    Lifetime          = 0x000D,
    XorPeerAddress    = 0x0012,
    Data              = 0x0013,
    XorRelayedAddress = 0x0016,
    RequestedTransport = 0x0019,
    DontFragment      = 0x001A,
    
    // Comprehension-optional (0x8000-0xFFFF)
    Software          = 0x8022,
    AlternateServer   = 0x8023,
    Fingerprint       = 0x8028
};

// ============================================================================
// STUN Error Codes (RFC 5389 Section 15.6)
// ============================================================================

enum class StunErrorCode : uint16_t {
    TryAlternate     = 300,
    BadRequest       = 400,
    Unauthorized     = 401,
    Forbidden        = 403,
    UnknownAttribute = 420,
    StaleNonce       = 438,
    ServerError      = 500,
    
    // TURN error codes (RFC 5766)
    AllocationMismatch = 437,
    WrongCredentials   = 441,
    UnsupportedTransportProtocol = 442,
    AllocationQuotaReached = 486,
    InsufficientCapacity = 508
};

// ============================================================================
// STUN Data Structures
// ============================================================================

/**
 * STUN error information
 */
struct StunError {
    StunErrorCode code;
    std::string reason;
    
    StunError() : code(StunErrorCode::ServerError) {}
    StunError(StunErrorCode c, const std::string& r = "") : code(c), reason(r) {}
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
    
    /// Get method from type
    StunMethod get_method() const;
    
    /// Check if this is a request
    bool is_request() const { return get_class() == StunMessageClass::Request; }
    
    /// Check if this is a success response
    bool is_success_response() const { return get_class() == StunMessageClass::SuccessResponse; }
    
    /// Check if this is an error response
    bool is_error_response() const { return get_class() == StunMessageClass::ErrorResponse; }
    
    /// Find attribute by type
    const StunAttribute* find_attribute(StunAttributeType attr_type) const;
    
    /// Add an attribute
    void add_attribute(StunAttributeType attr_type, const std::vector<uint8_t>& value);
    
    /// Add XOR-MAPPED-ADDRESS attribute
    void add_xor_mapped_address(const Address& addr);
    
    /// Add XOR-RELAYED-ADDRESS attribute (TURN)
    void add_xor_relayed_address(const Address& addr);
    
    /// Add ERROR-CODE attribute
    void add_error_code(StunErrorCode code, const std::string& reason = "");
    
    /// Add USERNAME attribute
    void add_username(const std::string& username);
    
    /// Add REALM attribute
    void add_realm(const std::string& realm);
    
    /// Add NONCE attribute
    void add_nonce(const std::string& nonce);
    
    /// Add SOFTWARE attribute
    void add_software(const std::string& software);
    
    /// Add LIFETIME attribute (TURN)
    void add_lifetime(uint32_t seconds);
    
    /// Add REQUESTED-TRANSPORT attribute (TURN)
    void add_requested_transport(uint8_t protocol);
    
    /// Add XOR-PEER-ADDRESS attribute (TURN)
    void add_xor_peer_address(const Address& addr);
    
    /// Add DATA attribute (TURN)
    void add_data(const std::vector<uint8_t>& data);
    
    /// Add CHANNEL-NUMBER attribute (TURN)
    void add_channel_number(uint16_t channel);
    
    /// Parse XOR-MAPPED-ADDRESS from attributes
    std::optional<Address> get_xor_mapped_address() const;
    
    /// Parse MAPPED-ADDRESS from attributes (legacy)
    std::optional<Address> get_mapped_address() const;
    
    /// Parse XOR-RELAYED-ADDRESS from attributes (TURN)
    std::optional<Address> get_xor_relayed_address() const;
    
    /// Parse XOR-PEER-ADDRESS from attributes (TURN)
    std::optional<Address> get_xor_peer_address() const;
    
    /// Parse ERROR-CODE from attributes
    std::optional<StunError> get_error() const;
    
    /// Parse LIFETIME from attributes (TURN)
    std::optional<uint32_t> get_lifetime() const;
    
    /// Parse DATA from attributes (TURN)
    std::optional<std::vector<uint8_t>> get_data() const;
    
    /// Parse REALM from attributes
    std::optional<std::string> get_realm() const;
    
    /// Parse NONCE from attributes
    std::optional<std::string> get_nonce() const;
    
    /// Serialize message to bytes
    std::vector<uint8_t> serialize() const;
    
    /// Serialize message with MESSAGE-INTEGRITY and FINGERPRINT
    std::vector<uint8_t> serialize_with_integrity(const std::string& key) const;
    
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
 * Compute long-term credential key: MD5(username:realm:password)
 */
std::vector<uint8_t> stun_compute_long_term_key(const std::string& username,
                                                 const std::string& realm,
                                                 const std::string& password);

/**
 * XOR an address with the magic cookie and transaction ID
 * Used for XOR-MAPPED-ADDRESS encoding/decoding
 */
Address stun_xor_address(const Address& addr,
                                   const std::array<uint8_t, STUN_TRANSACTION_ID_SIZE>& transaction_id);

} // namespace librats
