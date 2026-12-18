#pragma once

// KRPC (BEP 5), the DHT's message format: bencoded dictionaries over UDP.
//
// KrpcMessage is the decoded form the DHT works with; KrpcProtocol builds, encodes and decodes
// it. Decoding reads hostile datagrams: anything malformed is an error (Errc::parse_error, with
// what was wrong), never an exception, and ids, info-hashes and ports are checked before a
// message is accepted.

#include "librats/core/address.h"
#include "librats/core/bytes.h"
#include "librats/core/ip_address.h"
#include "librats/core/result.h"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace librats {

using NodeId = std::array<uint8_t, 20>;
using InfoHash = std::array<uint8_t, 20>;

enum class KrpcMessageType : std::uint8_t {
    Query,
    Response,
    Error,
};

enum class KrpcQueryType : std::uint8_t {
    Ping,
    FindNode,
    GetPeers,
    AnnouncePeer,
};

// The codes BEP 5 defines; a received error keeps whatever code the peer sent.
// NOLINTNEXTLINE(performance-enum-size): holds any 32-bit code a peer sends, not just these
enum class KrpcErrorCode : std::int32_t {
    GenericError = 201,
    ServerError = 202,
    ProtocolError = 203,
    MethodUnknown = 204,
};

// A DHT contact: node id and the endpoint it is reached at.
struct KrpcNode {
    NodeId id{};
    IpAddress ip;
    uint16_t port = 0;

    KrpcNode() = default;
    KrpcNode(const NodeId& node_id, const IpAddress& ip_addr, uint16_t port_num)
        : id(node_id), ip(ip_addr), port(port_num) {}
};

struct KrpcMessage {
    KrpcMessageType type = KrpcMessageType::Query;
    std::string transaction_id;

    // Queries. A method this side does not know is read as a ping.
    KrpcQueryType query_type = KrpcQueryType::Ping;
    NodeId sender_id{};
    NodeId target_id{};
    InfoHash info_hash{};
    uint16_t port = 0;
    bool implied_port = false; // BEP 5: use the UDP source port instead of `port`
    std::string token;

    // BEP 32: the node families a query asks for ("n4", "n6"). Empty: the family the query
    // arrived on.
    std::vector<std::string> want;

    // Responses.
    NodeId response_id{};
    std::vector<KrpcNode> nodes; // IPv4 and IPv6 mixed; encoded as "nodes" and "nodes6"
    std::vector<Address> peers;

    // BEP 42: the top-level "ip" field. In a response we send, the requester's address as we
    // see it; in one we receive, our own address as the responder sees it.
    IpAddress external_ip;
    uint16_t external_port = 0;

    // Errors.
    KrpcErrorCode error_code = KrpcErrorCode::GenericError;
    std::string error_message;
};

class KrpcProtocol {
public:
    static KrpcMessage create_ping_query(const std::string& transaction_id,
                                         const NodeId& sender_id);
    static KrpcMessage create_find_node_query(const std::string& transaction_id,
                                              const NodeId& sender_id, const NodeId& target_id);
    static KrpcMessage create_get_peers_query(const std::string& transaction_id,
                                              const NodeId& sender_id, const InfoHash& info_hash);
    static KrpcMessage create_announce_peer_query(const std::string& transaction_id,
                                                  const NodeId& sender_id,
                                                  const InfoHash& info_hash, uint16_t port,
                                                  const std::string& token,
                                                  bool implied_port = false);

    static KrpcMessage create_ping_response(const std::string& transaction_id,
                                            const NodeId& response_id);
    static KrpcMessage create_find_node_response(const std::string& transaction_id,
                                                 const NodeId& response_id,
                                                 const std::vector<KrpcNode>& nodes);
    static KrpcMessage create_get_peers_response(const std::string& transaction_id,
                                                 const NodeId& response_id,
                                                 const std::vector<Address>& peers,
                                                 const std::string& token);
    static KrpcMessage create_get_peers_response_with_nodes(const std::string& transaction_id,
                                                            const NodeId& response_id,
                                                            const std::vector<KrpcNode>& nodes,
                                                            const std::string& token);
    static KrpcMessage create_announce_peer_response(const std::string& transaction_id,
                                                     const NodeId& response_id);

    static KrpcMessage create_error(const std::string& transaction_id, KrpcErrorCode error_code,
                                    const std::string& error_message);

    // Canonical bencode of `message`.
    static std::vector<uint8_t> encode_message(const KrpcMessage& message);
    // Decodes one datagram. Errc::parse_error says what is wrong with a malformed one.
    static Result<KrpcMessage> decode_message(ByteView data);

    // The method name ("ping", "find_node", "get_peers", "announce_peer").
    static std::string_view query_type_to_string(KrpcQueryType type);

    // Compact forms: 4 or 16 address bytes and a big-endian port (6 / 18 bytes) for a peer, the
    // node id before that (26 / 38 bytes) for a node.
    static std::string compact_peer_info(const Address& peer);
    static std::string compact_node_info(const KrpcNode& node);
    // One "values" entry: one IPv6 peer if it is 18 bytes long, else IPv4 peers 6 bytes each
    // (some implementations concatenate them). Empty if the size fits neither.
    static std::vector<Address> parse_compact_peer_info(std::string_view compact_info);
    // "nodes" (26-byte records) or, with ipv6, "nodes6" (38). Empty if the size is not a
    // multiple of the record.
    static std::vector<KrpcNode> parse_compact_node_info(std::string_view compact_info,
                                                         bool ipv6 = false);
};

} // namespace librats
