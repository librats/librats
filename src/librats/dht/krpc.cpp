#include "librats/dht/krpc.h"

#include <degitx/bencode/bencode.hpp>
#include <degitx/core/arena.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <format>
#include <limits>
#include <optional>
#include <span>

namespace librats {

namespace bencode = degitx::bencode;

namespace {

KrpcMessage make_query(const std::string& transaction_id, KrpcQueryType query_type,
                       const NodeId& sender_id) {
    KrpcMessage message;
    message.type = KrpcMessageType::Query;
    message.transaction_id = transaction_id;
    message.query_type = query_type;
    message.sender_id = sender_id;
    return message;
}

KrpcMessage make_response(const std::string& transaction_id, const NodeId& response_id) {
    KrpcMessage message;
    message.type = KrpcMessageType::Response;
    message.transaction_id = transaction_id;
    message.response_id = response_id;
    return message;
}

std::span<const std::uint8_t> id_bytes(const std::array<std::uint8_t, 20>& id) {
    return {id.data(), id.size()};
}

// Appends an address in compact form: its 4 or 16 bytes, 0.0.0.0 for an unspecified one (the
// record length must stay valid).
void append_compact_address(const IpAddress& ip, std::string& out) {
    const ByteView bytes = ip.bytes();
    if (bytes.empty()) {
        out.append(4, '\0');
        return;
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): bytes viewed as text
    out.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

// Appends a peer in compact form: address and big-endian port.
void append_compact_peer(const Address& peer, std::string& out) {
    append_compact_address(peer.ip, out);
    out += static_cast<char>(peer.port >> 8);
    out += static_cast<char>(peer.port & 0xFF);
}

// Appends a node in compact form: id, address, port.
void append_compact_node(const KrpcNode& node, std::string& out) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): bytes viewed as text
    out.append(reinterpret_cast<const char*>(node.id.data()), node.id.size());
    append_compact_peer(Address(node.ip, node.port), out);
}

// The address of `size` bytes at `offset`, and the big-endian port after it. The caller has
// checked that they are in range.
Address read_compact_endpoint(std::string_view compact, std::size_t offset, std::size_t size) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): text viewed as bytes
    const auto* bytes = reinterpret_cast<const uint8_t*>(compact.data()) + offset;
    const IpAddress ip = IpAddress::from_bytes(ByteView(bytes, size)).value_or(IpAddress{});
    const auto port = static_cast<uint16_t>((bytes[size] << 8) | bytes[size + 1]);
    return {ip, port};
}

// Appends the peers of one "values" entry: one IPv6 peer if it is 18 bytes long, else IPv4
// peers 6 bytes each. Nothing if the size fits neither.
void append_compact_peers(std::string_view compact, std::vector<Address>& out) {
    std::size_t address_size = 4;
    if (compact.size() == 18) {
        address_size = 16;
    } else if (compact.size() % 6 != 0) {
        return;
    }
    const std::size_t record_size = address_size + 2;
    for (std::size_t offset = 0; offset + record_size <= compact.size(); offset += record_size) {
        out.push_back(read_compact_endpoint(compact, offset, address_size));
    }
}

// Appends the nodes of "nodes" (26-byte records) or, with ipv6, "nodes6" (38). Nothing if the
// size is not a multiple of the record.
void append_compact_nodes(std::string_view compact, bool ipv6, std::vector<KrpcNode>& out) {
    const std::size_t address_size = ipv6 ? 16 : 4;
    const std::size_t record_size = NodeId{}.size() + address_size + 2;
    if (compact.size() % record_size != 0) {
        return;
    }
    out.reserve(out.size() + (compact.size() / record_size));
    for (std::size_t offset = 0; offset < compact.size(); offset += record_size) {
        KrpcNode& node = out.emplace_back();
        std::ranges::copy(compact.substr(offset, node.id.size()), node.id.begin());
        const Address endpoint =
            read_compact_endpoint(compact, offset + node.id.size(), address_size);
        node.ip = endpoint.ip;
        node.port = endpoint.port;
    }
}

// ---- encoding ----

using Writer = bencode::Writer<std::vector<std::uint8_t>>;

void write_query(Writer& w, const KrpcMessage& message) {
    w.begin_dict();
    w.key("a");
    w.begin_dict();
    w.key("id");
    w.value(id_bytes(message.sender_id));
    switch (message.query_type) {
    case KrpcQueryType::Ping:
        break;
    case KrpcQueryType::FindNode:
        w.key("target");
        w.value(id_bytes(message.target_id));
        break;
    case KrpcQueryType::GetPeers:
        w.key("info_hash");
        w.value(id_bytes(message.info_hash));
        break;
    case KrpcQueryType::AnnouncePeer:
        if (message.implied_port) {
            w.key("implied_port");
            w.value(1);
        }
        w.key("info_hash");
        w.value(id_bytes(message.info_hash));
        w.key("port");
        w.value(message.port);
        w.key("token");
        w.value(message.token);
        break;
    }
    if (!message.want.empty()) {
        w.key("want");
        w.begin_list();
        for (const std::string& family : message.want) {
            w.value(family);
        }
        w.end_list();
    }
    w.end_dict();
    w.key("q");
    w.value(KrpcProtocol::query_type_to_string(message.query_type));
    w.key("t");
    w.value(message.transaction_id);
    w.key("y");
    w.value("q");
    w.end_dict();
}

void write_response(Writer& w, const KrpcMessage& message) {
    w.begin_dict();
    // BEP 42: the requester's address as we see it.
    std::string compact; // one compact peer at a time, reused
    if (!message.external_ip.is_unspecified()) {
        append_compact_peer(Address(message.external_ip, message.external_port), compact);
        w.key("ip");
        w.value(compact);
    }
    w.key("r");
    w.begin_dict();
    w.key("id");
    w.value(id_bytes(message.response_id));
    // BEP 32: IPv4 contacts in "nodes", IPv6 ones in "nodes6".
    std::string nodes;
    std::string nodes6;
    for (const KrpcNode& node : message.nodes) {
        append_compact_node(node, node.ip.is_v6() ? nodes6 : nodes);
    }
    if (!nodes.empty()) {
        w.key("nodes");
        w.value(nodes);
    }
    if (!nodes6.empty()) {
        w.key("nodes6");
        w.value(nodes6);
    }
    if (!message.token.empty()) {
        w.key("token");
        w.value(message.token);
    }
    if (!message.peers.empty()) {
        w.key("values");
        w.begin_list();
        for (const Address& peer : message.peers) {
            compact.clear();
            append_compact_peer(peer, compact);
            w.value(compact);
        }
        w.end_list();
    }
    w.end_dict();
    w.key("t");
    w.value(message.transaction_id);
    w.key("y");
    w.value("r");
    w.end_dict();
}

void write_error(Writer& w, const KrpcMessage& message) {
    w.begin_dict();
    w.key("e");
    w.begin_list();
    w.value(static_cast<std::int32_t>(message.error_code));
    w.value(message.error_message);
    w.end_list();
    w.key("t");
    w.value(message.transaction_id);
    w.key("y");
    w.value("e");
    w.end_dict();
}

// ---- decoding ----

Error malformed(std::string_view what) {
    return Error{Errc::parse_error, std::format("KRPC message {}", what)};
}

// A 20-byte id or info-hash, or nullopt for anything else.
std::optional<NodeId> read_id(bencode::Node node) {
    const std::optional<std::string_view> bytes = node.get_string();
    if (!bytes || bytes->size() != NodeId{}.size()) {
        return std::nullopt;
    }
    NodeId id{};
    std::ranges::copy(*bytes, id.begin());
    return id;
}

KrpcQueryType query_type_of(std::string_view method) {
    if (method == "find_node") {
        return KrpcQueryType::FindNode;
    }
    if (method == "get_peers") {
        return KrpcQueryType::GetPeers;
    }
    if (method == "announce_peer") {
        return KrpcQueryType::AnnouncePeer;
    }
    return KrpcQueryType::Ping; // "ping", and a method this side does not know
}

Status read_query(bencode::Node root, KrpcMessage& message) {
    const std::optional<std::string_view> method = root.find("q").get_string();
    const bencode::Node args = root.find("a");
    if (!method || !args.is_dict()) {
        return malformed("is a query without a method or arguments");
    }
    message.type = KrpcMessageType::Query;
    message.query_type = query_type_of(*method);

    const std::optional<NodeId> sender = read_id(args.find("id"));
    if (!sender) {
        return malformed("has no 20-byte sender id");
    }
    message.sender_id = *sender;

    for (const bencode::Node family : args.find("want").elements()) {
        const std::optional<std::string_view> name = family.get_string();
        if (name && (*name == "n4" || *name == "n6")) {
            message.want.emplace_back(*name);
        }
    }

    switch (message.query_type) {
    case KrpcQueryType::Ping:
        break;
    case KrpcQueryType::FindNode: {
        const std::optional<NodeId> target = read_id(args.find("target"));
        if (!target) {
            return malformed("is a find_node without a 20-byte target");
        }
        message.target_id = *target;
        break;
    }
    case KrpcQueryType::GetPeers:
    case KrpcQueryType::AnnouncePeer: {
        const std::optional<NodeId> info_hash = read_id(args.find("info_hash"));
        if (!info_hash) {
            return malformed(std::format("is a {} without a 20-byte info_hash", *method));
        }
        message.info_hash = *info_hash;
        if (message.query_type == KrpcQueryType::GetPeers) {
            break;
        }
        message.implied_port = args.find("implied_port").get_integer().value_or(0) != 0;
        const std::optional<std::int64_t> port = args.find("port").get_integer();
        if (port && *port >= 0 && *port <= (std::numeric_limits<uint16_t>::max)()) {
            message.port = static_cast<uint16_t>(*port);
        }
        if (message.port == 0 && !message.implied_port) {
            return malformed("is an announce_peer without a port");
        }
        const std::optional<std::string_view> token = args.find("token").get_string();
        if (!token) {
            return malformed("is an announce_peer without a token");
        }
        message.token = *token;
        break;
    }
    }
    return {};
}

Status read_response(bencode::Node root, KrpcMessage& message) {
    const bencode::Node reply = root.find("r");
    const std::optional<NodeId> responder = read_id(reply.find("id"));
    if (!responder) {
        return malformed("is a response without a 20-byte responder id");
    }
    message.type = KrpcMessageType::Response;
    message.response_id = *responder;

    // BEP 32: "nodes" holds IPv4 contacts, "nodes6" IPv6 ones.
    if (const std::optional<std::string_view> nodes = reply.find("nodes").get_string()) {
        append_compact_nodes(*nodes, /*ipv6=*/false, message.nodes);
    }
    if (const std::optional<std::string_view> nodes6 = reply.find("nodes6").get_string()) {
        append_compact_nodes(*nodes6, /*ipv6=*/true, message.nodes);
    }
    const bencode::Node values = reply.find("values");
    message.peers.reserve(values.size()); // one peer per entry, as BEP 5 sends them
    for (const bencode::Node value : values.elements()) {
        if (const std::optional<std::string_view> compact = value.get_string()) {
            append_compact_peers(*compact, message.peers);
        }
    }
    if (const std::optional<std::string_view> token = reply.find("token").get_string()) {
        message.token = *token;
    }
    // BEP 42: our own address as the responder sees it.
    if (const std::optional<std::string_view> ip = root.find("ip").get_string();
        ip && (ip->size() == 6 || ip->size() == 18)) {
        const Address endpoint = read_compact_endpoint(*ip, 0, ip->size() - 2);
        message.external_ip = endpoint.ip;
        message.external_port = endpoint.port;
    }
    return {};
}

Status read_error(bencode::Node root, KrpcMessage& message) {
    const bencode::Node error = root.find("e");
    const std::optional<std::int64_t> code = error.at(0).get_integer();
    const std::optional<std::string_view> text = error.at(1).get_string();
    if (!code || !text) {
        return malformed("is an error without a code and a message");
    }
    message.type = KrpcMessageType::Error;
    message.error_code = *code >= (std::numeric_limits<std::int32_t>::min)() &&
                                 *code <= (std::numeric_limits<std::int32_t>::max)()
                             ? static_cast<KrpcErrorCode>(*code)
                             : KrpcErrorCode::GenericError;
    message.error_message = *text;
    return {};
}

} // namespace

KrpcMessage KrpcProtocol::create_ping_query(const std::string& transaction_id,
                                            const NodeId& sender_id) {
    return make_query(transaction_id, KrpcQueryType::Ping, sender_id);
}

KrpcMessage KrpcProtocol::create_find_node_query(const std::string& transaction_id,
                                                 const NodeId& sender_id, const NodeId& target_id) {
    KrpcMessage message = make_query(transaction_id, KrpcQueryType::FindNode, sender_id);
    message.target_id = target_id;
    return message;
}

KrpcMessage KrpcProtocol::create_get_peers_query(const std::string& transaction_id,
                                                 const NodeId& sender_id,
                                                 const InfoHash& info_hash) {
    KrpcMessage message = make_query(transaction_id, KrpcQueryType::GetPeers, sender_id);
    message.info_hash = info_hash;
    return message;
}

KrpcMessage KrpcProtocol::create_announce_peer_query(const std::string& transaction_id,
                                                     const NodeId& sender_id,
                                                     const InfoHash& info_hash, uint16_t port,
                                                     const std::string& token, bool implied_port) {
    KrpcMessage message = make_query(transaction_id, KrpcQueryType::AnnouncePeer, sender_id);
    message.info_hash = info_hash;
    message.port = port;
    message.implied_port = implied_port;
    message.token = token;
    return message;
}

KrpcMessage KrpcProtocol::create_ping_response(const std::string& transaction_id,
                                               const NodeId& response_id) {
    return make_response(transaction_id, response_id);
}

KrpcMessage KrpcProtocol::create_find_node_response(const std::string& transaction_id,
                                                    const NodeId& response_id,
                                                    const std::vector<KrpcNode>& nodes) {
    KrpcMessage message = make_response(transaction_id, response_id);
    message.nodes = nodes;
    return message;
}

KrpcMessage KrpcProtocol::create_get_peers_response(const std::string& transaction_id,
                                                    const NodeId& response_id,
                                                    const std::vector<Address>& peers,
                                                    const std::string& token) {
    KrpcMessage message = make_response(transaction_id, response_id);
    message.peers = peers;
    message.token = token;
    return message;
}

KrpcMessage KrpcProtocol::create_get_peers_response_with_nodes(const std::string& transaction_id,
                                                               const NodeId& response_id,
                                                               const std::vector<KrpcNode>& nodes,
                                                               const std::string& token) {
    KrpcMessage message = make_response(transaction_id, response_id);
    message.nodes = nodes;
    message.token = token;
    return message;
}

KrpcMessage KrpcProtocol::create_announce_peer_response(const std::string& transaction_id,
                                                        const NodeId& response_id) {
    return make_response(transaction_id, response_id);
}

KrpcMessage KrpcProtocol::create_error(const std::string& transaction_id, KrpcErrorCode error_code,
                                       const std::string& error_message) {
    KrpcMessage message;
    message.type = KrpcMessageType::Error;
    message.transaction_id = transaction_id;
    message.error_code = error_code;
    message.error_message = error_message;
    return message;
}

std::vector<uint8_t> KrpcProtocol::encode_message(const KrpcMessage& message) {
    std::vector<uint8_t> out;
    out.reserve(128 + (message.nodes.size() * 38) + (message.peers.size() * 21));
    Writer w(out);
    switch (message.type) {
    case KrpcMessageType::Query:
        write_query(w, message);
        break;
    case KrpcMessageType::Response:
        write_response(w, message);
        break;
    case KrpcMessageType::Error:
        write_error(w, message);
        break;
    }
    return out;
}

Result<KrpcMessage> KrpcProtocol::decode_message(ByteView data) {
    // A datagram's index usually fits in the stack buffer, so decoding allocates only the
    // message's own strings and vectors.
    std::array<std::byte, 4096> buffer; // NOLINT(cppcoreguidelines-pro-type-member-init)
    degitx::MonotonicArena arena(buffer);
    bencode::Document doc(&arena);
    DEGITX_TRY(bencode::decode(std::span(data.data(), data.size()), doc));

    const bencode::Node root = doc.root();
    const std::optional<std::string_view> transaction = root.find("t").get_string();
    const std::optional<std::string_view> kind = root.find("y").get_string();
    if (!transaction || !kind) {
        return malformed("has no transaction id or type");
    }
    KrpcMessage message;
    message.transaction_id = *transaction;
    if (*kind == "q") {
        DEGITX_TRY(read_query(root, message));
    } else if (*kind == "r") {
        DEGITX_TRY(read_response(root, message));
    } else if (*kind == "e") {
        DEGITX_TRY(read_error(root, message));
    } else {
        return malformed("has an unknown type");
    }
    return message;
}

std::string_view KrpcProtocol::query_type_to_string(KrpcQueryType type) {
    switch (type) {
    case KrpcQueryType::Ping:
        return "ping";
    case KrpcQueryType::FindNode:
        return "find_node";
    case KrpcQueryType::GetPeers:
        return "get_peers";
    case KrpcQueryType::AnnouncePeer:
        return "announce_peer";
    }
    return "ping";
}

std::string KrpcProtocol::compact_peer_info(const Address& peer) {
    std::string result;
    result.reserve(18);
    append_compact_peer(peer, result);
    return result;
}

std::string KrpcProtocol::compact_node_info(const KrpcNode& node) {
    std::string result;
    result.reserve(38);
    append_compact_node(node, result);
    return result;
}

std::vector<Address> KrpcProtocol::parse_compact_peer_info(std::string_view compact_info) {
    std::vector<Address> peers;
    append_compact_peers(compact_info, peers);
    return peers;
}

std::vector<KrpcNode> KrpcProtocol::parse_compact_node_info(std::string_view compact_info,
                                                            bool ipv6) {
    std::vector<KrpcNode> nodes;
    append_compact_nodes(compact_info, ipv6, nodes);
    return nodes;
}

} // namespace librats
