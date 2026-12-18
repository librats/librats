#include "baseline/stable_krpc.h"

#include "baseline/stable_bencode.h"

#include <algorithm>
#include <string>

namespace librats_stable {

using librats::Address;
using librats::ByteView;
using librats::IpAddress;
using librats::KrpcErrorCode;
using librats::KrpcMessage;
using librats::KrpcMessageType;
using librats::KrpcNode;
using librats::KrpcQueryType;
using librats::NodeId;

namespace {

std::string node_id_to_string(const NodeId& id) {
    return std::string(id.begin(), id.end());
}

NodeId string_to_node_id(const std::string& str) {
    NodeId id;
    if (str.size() >= 20) {
        std::copy_n(str.begin(), 20, id.begin());
    } else {
        std::fill(id.begin(), id.end(), uint8_t{0});
        std::copy(str.begin(), str.end(), id.begin());
    }
    return id;
}

std::string query_type_to_string(KrpcQueryType type) {
    switch (type) {
        case KrpcQueryType::Ping: return "ping";
        case KrpcQueryType::FindNode: return "find_node";
        case KrpcQueryType::GetPeers: return "get_peers";
        case KrpcQueryType::AnnouncePeer: return "announce_peer";
        default: return "ping";
    }
}

KrpcQueryType string_to_query_type(const std::string& str) {
    if (str == "ping") return KrpcQueryType::Ping;
    if (str == "find_node") return KrpcQueryType::FindNode;
    if (str == "get_peers") return KrpcQueryType::GetPeers;
    if (str == "announce_peer") return KrpcQueryType::AnnouncePeer;
    return KrpcQueryType::Ping; // Default
}

size_t append_compact_address(const IpAddress& ip, std::string& out) {
    const ByteView b = ip.bytes();
    if (b.empty()) {  // unspecified — emit 0.0.0.0 to keep the record length valid
        out.append(4, '\x00');
        return 4;
    }
    out.append(reinterpret_cast<const char*>(b.data()), b.size());
    return b.size();
}

IpAddress read_compact_ip(const std::string& compact_info, size_t offset, size_t addr_len) {
    const auto* p = reinterpret_cast<const uint8_t*>(compact_info.data()) + offset;
    return IpAddress::from_bytes(ByteView(p, addr_len)).value_or(IpAddress{});
}

std::string compact_peer_info(const Address& peer) {
    std::string result;
    result.reserve(18);
    append_compact_address(peer.ip, result);
    result += static_cast<char>((peer.port >> 8) & 0xFF);
    result += static_cast<char>(peer.port & 0xFF);
    return result;
}

std::string compact_node_info(const KrpcNode& node) {
    std::string result;
    result.reserve(38);
    result += node_id_to_string(node.id);
    append_compact_address(node.ip, result);
    result += static_cast<char>((node.port >> 8) & 0xFF);
    result += static_cast<char>(node.port & 0xFF);
    return result;
}

std::vector<Address> parse_compact_peer_info(const std::string& compact_info) {
    std::vector<Address> peers;
    size_t record_size = 6;
    size_t addr_len = 4;
    if (compact_info.size() == 18) {
        record_size = 18;
        addr_len = 16;
    } else if (compact_info.size() % 6 != 0) {
        return peers;
    }
    for (size_t i = 0; i + record_size <= compact_info.size(); i += record_size) {
        IpAddress ip = read_compact_ip(compact_info, i, addr_len);
        const auto port = static_cast<uint16_t>(
            (static_cast<uint8_t>(compact_info[i + addr_len]) << 8) |
            static_cast<uint8_t>(compact_info[i + addr_len + 1]));
        peers.emplace_back(ip, port);
    }
    return peers;
}

std::vector<KrpcNode> parse_compact_node_info(const std::string& compact_info, bool ipv6) {
    std::vector<KrpcNode> nodes;
    const size_t addr_len = ipv6 ? 16 : 4;
    const size_t record_size = 20 + addr_len + 2;
    if (compact_info.size() % record_size != 0) {
        return nodes;
    }
    for (size_t i = 0; i < compact_info.size(); i += record_size) {
        NodeId node_id;
        std::copy_n(compact_info.begin() + static_cast<std::ptrdiff_t>(i), 20, node_id.begin());
        IpAddress ip = read_compact_ip(compact_info, i + 20, addr_len);
        const auto port = static_cast<uint16_t>(
            (static_cast<uint8_t>(compact_info[i + 20 + addr_len]) << 8) |
            static_cast<uint8_t>(compact_info[i + 20 + addr_len + 1]));
        nodes.emplace_back(node_id, ip, port);
    }
    return nodes;
}

BencodeValue encode_query(const KrpcMessage& message) {
    BencodeValue root = BencodeValue::create_dict();
    root["t"] = BencodeValue(message.transaction_id);
    root["y"] = BencodeValue("q");
    root["q"] = BencodeValue(query_type_to_string(message.query_type));
    BencodeValue args = BencodeValue::create_dict();
    args["id"] = BencodeValue(node_id_to_string(message.sender_id));
    switch (message.query_type) {
        case KrpcQueryType::Ping:
            break;
        case KrpcQueryType::FindNode:
            args["target"] = BencodeValue(node_id_to_string(message.target_id));
            break;
        case KrpcQueryType::GetPeers:
            args["info_hash"] = BencodeValue(node_id_to_string(message.info_hash));
            break;
        case KrpcQueryType::AnnouncePeer:
            args["info_hash"] = BencodeValue(node_id_to_string(message.info_hash));
            args["port"] = BencodeValue(static_cast<int64_t>(message.port));
            args["token"] = BencodeValue(message.token);
            if (message.implied_port) {
                args["implied_port"] = BencodeValue(static_cast<int64_t>(1));
            }
            break;
    }
    if (!message.want.empty()) {
        BencodeValue want_list = BencodeValue::create_list();
        for (const auto& w : message.want) {
            want_list.push_back(BencodeValue(w));
        }
        args["want"] = want_list;
    }
    root["a"] = args;
    return root;
}

BencodeValue encode_response(const KrpcMessage& message) {
    BencodeValue root = BencodeValue::create_dict();
    root["t"] = BencodeValue(message.transaction_id);
    root["y"] = BencodeValue("r");
    BencodeValue response = BencodeValue::create_dict();
    response["id"] = BencodeValue(node_id_to_string(message.response_id));
    if (!message.nodes.empty()) {
        std::string compact_nodes_v4;
        std::string compact_nodes_v6;
        for (const auto& node : message.nodes) {
            if (node.ip.is_v6()) {
                compact_nodes_v6 += compact_node_info(node);
            } else {
                compact_nodes_v4 += compact_node_info(node);
            }
        }
        if (!compact_nodes_v4.empty()) {
            response["nodes"] = BencodeValue(compact_nodes_v4);
        }
        if (!compact_nodes_v6.empty()) {
            response["nodes6"] = BencodeValue(compact_nodes_v6);
        }
    }
    if (!message.peers.empty()) {
        BencodeValue values = BencodeValue::create_list();
        for (const auto& peer : message.peers) {
            values.push_back(BencodeValue(compact_peer_info(peer)));
        }
        response["values"] = values;
    }
    if (!message.token.empty()) {
        response["token"] = BencodeValue(message.token);
    }
    root["r"] = response;
    if (!message.external_ip.is_unspecified()) {
        std::string compact = compact_peer_info(Address(message.external_ip, message.external_port));
        if (!compact.empty()) {
            root["ip"] = BencodeValue(compact);
        }
    }
    return root;
}

BencodeValue encode_error(const KrpcMessage& message) {
    BencodeValue root = BencodeValue::create_dict();
    root["t"] = BencodeValue(message.transaction_id);
    root["y"] = BencodeValue("e");
    BencodeValue error = BencodeValue::create_list();
    error.push_back(BencodeValue(static_cast<int64_t>(message.error_code)));
    error.push_back(BencodeValue(message.error_message));
    root["e"] = error;
    return root;
}

std::unique_ptr<KrpcMessage> decode_query(const BencodeValue& data) {
    if (!data.has_key("q") || !data.has_key("a")) {
        return nullptr;
    }
    auto message = std::make_unique<KrpcMessage>();
    message->type = KrpcMessageType::Query;
    message->transaction_id = data["t"].as_string();
    std::string query_method = data["q"].as_string();
    message->query_type = string_to_query_type(query_method);
    const BencodeValue& args = data["a"];
    if (!args.is_dict() || !args.has_key("id")) {
        return nullptr;
    }
    message->sender_id = string_to_node_id(args["id"].as_string());
    if (args.has_key("want")) {
        const BencodeValue& want_list = args["want"];
        if (want_list.is_list()) {
            for (size_t i = 0; i < want_list.size(); ++i) {
                message->want.push_back(want_list[i].as_string());
            }
        }
    }
    switch (message->query_type) {
        case KrpcQueryType::Ping:
            break;
        case KrpcQueryType::FindNode:
            if (args.has_key("target")) {
                message->target_id = string_to_node_id(args["target"].as_string());
            }
            break;
        case KrpcQueryType::GetPeers:
            if (args.has_key("info_hash")) {
                message->info_hash = string_to_node_id(args["info_hash"].as_string());
            }
            break;
        case KrpcQueryType::AnnouncePeer:
            if (args.has_key("info_hash")) {
                message->info_hash = string_to_node_id(args["info_hash"].as_string());
            }
            if (args.has_key("port")) {
                message->port = static_cast<uint16_t>(args["port"].as_integer());
            }
            if (args.has_key("token")) {
                message->token = args["token"].as_string();
            }
            if (args.has_key("implied_port")) {
                message->implied_port = (args["implied_port"].as_integer() != 0);
            }
            break;
    }
    return message;
}

std::unique_ptr<KrpcMessage> decode_response(const BencodeValue& data) {
    if (!data.has_key("r")) {
        return nullptr;
    }
    auto message = std::make_unique<KrpcMessage>();
    message->type = KrpcMessageType::Response;
    message->transaction_id = data["t"].as_string();
    const BencodeValue& response = data["r"];
    if (!response.is_dict() || !response.has_key("id")) {
        return nullptr;
    }
    message->response_id = string_to_node_id(response["id"].as_string());
    if (response.has_key("nodes")) {
        std::string compact_nodes = response["nodes"].as_string();
        message->nodes = parse_compact_node_info(compact_nodes, /*ipv6=*/false);
    }
    if (response.has_key("nodes6")) {
        std::string compact_nodes6 = response["nodes6"].as_string();
        auto nodes6 = parse_compact_node_info(compact_nodes6, /*ipv6=*/true);
        message->nodes.insert(message->nodes.end(), nodes6.begin(), nodes6.end());
    }
    if (response.has_key("values")) {
        const BencodeValue& values = response["values"];
        if (values.is_list()) {
            for (size_t i = 0; i < values.size(); ++i) {
                std::string compact_peers = values[i].as_string();
                auto peers = parse_compact_peer_info(compact_peers);
                message->peers.insert(message->peers.end(), peers.begin(), peers.end());
            }
        }
    }
    if (response.has_key("token")) {
        message->token = response["token"].as_string();
    }
    if (data.has_key("ip")) {
        auto endpoints = parse_compact_peer_info(data["ip"].as_string());
        if (!endpoints.empty()) {
            message->external_ip = endpoints[0].ip;
            message->external_port = endpoints[0].port;
        }
    }
    return message;
}

std::unique_ptr<KrpcMessage> decode_error(const BencodeValue& data) {
    if (!data.has_key("e")) {
        return nullptr;
    }
    auto message = std::make_unique<KrpcMessage>();
    message->type = KrpcMessageType::Error;
    message->transaction_id = data["t"].as_string();
    const BencodeValue& error = data["e"];
    if (!error.is_list() || error.size() < 2) {
        return nullptr;
    }
    message->error_code = static_cast<KrpcErrorCode>(error[0].as_integer());
    message->error_message = error[1].as_string();
    return message;
}

} // namespace

std::vector<std::uint8_t> krpc_encode(const KrpcMessage& message) {
    BencodeValue root;
    switch (message.type) {
        case KrpcMessageType::Query:
            root = encode_query(message);
            break;
        case KrpcMessageType::Response:
            root = encode_response(message);
            break;
        case KrpcMessageType::Error:
            root = encode_error(message);
            break;
        default:
            return {};
    }
    return root.encode();
}

std::unique_ptr<KrpcMessage> krpc_decode(const std::vector<std::uint8_t>& data) {
    try {
        BencodeValue root = bencode::decode(data);
        if (!root.is_dict()) {
            return nullptr;
        }
        if (!root.has_key("t") || !root.has_key("y")) {
            return nullptr;
        }
        std::string transaction_id = root["t"].as_string();
        std::string message_type = root["y"].as_string();
        if (message_type == "q") {
            return decode_query(root);
        } else if (message_type == "r") {
            return decode_response(root);
        } else if (message_type == "e") {
            return decode_error(root);
        } else {
            return nullptr;
        }
    } catch (const std::exception&) {
        return nullptr;
    }
}

} // namespace librats_stable
