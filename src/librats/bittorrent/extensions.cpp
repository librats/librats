#include "librats/bittorrent/extensions.h"
#include "librats/bittorrent/byte_io.h"

#include <degitx/bencode/bencode.hpp>
#include <degitx/core/arena.hpp>

#include <array>
#include <cstddef>
#include <cstdio>
#include <limits>
#include <span>
#include <string_view>

namespace librats::bittorrent::ext {

namespace {

using Writer = degitx::bencode::Writer<Bytes>;

std::span<const std::uint8_t> as_span(ByteView v) { return {v.data(), v.size()}; }

/// Parse "a.b.c.d" into 4 bytes. Returns false on anything that isn't dotted IPv4.
bool ipv4_to_bytes(const std::string& ip, std::uint8_t out[4]) {
    unsigned a, b, c, d;
    char extra;
    if (std::sscanf(ip.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    out[0] = std::uint8_t(a); out[1] = std::uint8_t(b);
    out[2] = std::uint8_t(c); out[3] = std::uint8_t(d);
    return true;
}

std::string ipv4_to_string(const std::uint8_t* b) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    return buf;
}

/// Pack peers into the 6-bytes-each compact form (4 IPv4 + 2 port BE).
std::string compact(const std::vector<PexPeer>& peers) {
    std::string out;
    for (const auto& p : peers) {
        std::uint8_t ip[4];
        if (!ipv4_to_bytes(p.ip, ip)) continue;
        out.append(reinterpret_cast<const char*>(ip), 4);
        std::uint8_t port[2];
        write_u16_be(port, p.port);
        out.append(reinterpret_cast<const char*>(port), 2);
    }
    return out;
}

std::vector<PexPeer> uncompact(std::string_view s) {
    std::vector<PexPeer> peers;
    for (std::size_t i = 0; i + 6 <= s.size(); i += 6) {
        const auto* b = reinterpret_cast<const std::uint8_t*>(s.data() + i);
        peers.push_back(PexPeer{ipv4_to_string(b), read_u16_be(b + 4)});
    }
    return peers;
}

// A bencoded id, size or port: the value when it is positive and fits in T, nullopt
// otherwise (absent, another type, out of range).
template <class T>
std::optional<T> positive(degitx::bencode::Node node) {
    const std::optional<std::int64_t> v = node.get_integer();
    constexpr auto kMax = static_cast<std::uint64_t>((std::numeric_limits<T>::max)());
    if (!v || *v <= 0 || static_cast<std::uint64_t>(*v) > kMax) return std::nullopt;
    return static_cast<T>(*v);
}

} // namespace

Bytes encode_handshake(std::uint32_t metadata_size, std::uint16_t listen_port) {
    Bytes out;
    Writer w(out);
    w.begin_dict();
    w.key("m");
    w.begin_dict();
    w.key("ut_metadata"); w.value(kUtMetadataLocalId);
    w.key("ut_pex");      w.value(kUtPexLocalId);
    w.end_dict();
    if (metadata_size > 0) { w.key("metadata_size"); w.value(metadata_size); }
    if (listen_port > 0)   { w.key("p");             w.value(listen_port); }
    w.key("v"); w.value("librats");
    w.end_dict();
    return out;
}

std::optional<PeerExtensions> decode_handshake(ByteView payload) {
    std::array<std::byte, 1024> buffer;  // NOLINT(cppcoreguidelines-pro-type-member-init)
    degitx::MonotonicArena arena(buffer);
    degitx::bencode::Document doc(&arena);
    if (!degitx::bencode::decode(as_span(payload), doc) || !doc.root().is_dict()) return std::nullopt;
    const degitx::bencode::Node d = doc.root();
    PeerExtensions ext;
    // BEP 10: an extension id is 1-255; 0 (or anything else) means "not supported".
    const degitx::bencode::Node m = d.find("m");
    ext.ut_metadata_id = positive<std::uint8_t>(m.find("ut_metadata")).value_or(0);
    ext.ut_pex_id      = positive<std::uint8_t>(m.find("ut_pex")).value_or(0);
    ext.metadata_size  = positive<std::uint32_t>(d.find("metadata_size")).value_or(0);
    ext.listen_port    = positive<std::uint16_t>(d.find("p")).value_or(0);
    return ext;
}

namespace {

Bytes encode_metadata_header(MetadataType type, std::uint32_t piece,
                             std::optional<std::uint32_t> total_size = std::nullopt) {
    Bytes out;
    Writer w(out);
    w.begin_dict();
    w.key("msg_type"); w.value(static_cast<std::uint8_t>(type));
    w.key("piece");    w.value(piece);
    if (total_size) { w.key("total_size"); w.value(*total_size); }
    w.end_dict();
    return out;
}

} // namespace

Bytes encode_metadata_request(std::uint32_t piece) {
    return encode_metadata_header(MetadataType::Request, piece);
}

Bytes encode_metadata_reject(std::uint32_t piece) {
    return encode_metadata_header(MetadataType::Reject, piece);
}

Bytes encode_metadata_data(std::uint32_t piece, std::uint32_t total_size, ByteView block) {
    Bytes out = encode_metadata_header(MetadataType::Data, piece, total_size);
    out.insert(out.end(), block.begin(), block.end());
    return out;
}

std::optional<MetadataMessage> decode_metadata(ByteView payload) {
    // The header dictionary is followed by the raw block of a Data message.
    degitx::bencode::DecodeOptions options;
    options.allow_trailing_data = true;
    std::array<std::byte, 1024> buffer;  // NOLINT(cppcoreguidelines-pro-type-member-init)
    degitx::MonotonicArena arena(buffer);
    degitx::bencode::Document doc(&arena);
    if (!degitx::bencode::decode(as_span(payload), doc, options) || !doc.root().is_dict())
        return std::nullopt;
    const degitx::bencode::Node d = doc.root();
    const std::optional<std::int64_t> type  = d.find("msg_type").get_integer();
    const std::optional<std::int64_t> piece = d.find("piece").get_integer();
    if (!type || !piece || *piece < 0 || *piece > (std::numeric_limits<std::uint32_t>::max)())
        return std::nullopt;
    // BEP 9: a message type this side does not know is ignored.
    if (*type != std::int64_t(MetadataType::Request) && *type != std::int64_t(MetadataType::Data) &&
        *type != std::int64_t(MetadataType::Reject))
        return std::nullopt;

    MetadataMessage msg;
    msg.type  = MetadataType(*type);
    msg.piece = std::uint32_t(*piece);
    if (msg.type == MetadataType::Data) {
        msg.total_size = positive<std::uint32_t>(d.find("total_size")).value_or(0);
        msg.block.assign(payload.begin() + std::ptrdiff_t(d.raw().size()), payload.end());
    }
    return msg;
}

Bytes encode_pex(const std::vector<PexPeer>& added, const std::vector<PexPeer>& dropped) {
    Bytes out;
    Writer w(out);
    w.begin_dict();
    w.key("added");   w.value(compact(added));
    w.key("dropped"); w.value(compact(dropped));
    w.end_dict();
    return out;
}

std::optional<PexMessage> decode_pex(ByteView payload) {
    std::array<std::byte, 1024> buffer;  // NOLINT(cppcoreguidelines-pro-type-member-init)
    degitx::MonotonicArena arena(buffer);
    degitx::bencode::Document doc(&arena);
    if (!degitx::bencode::decode(as_span(payload), doc) || !doc.root().is_dict()) return std::nullopt;
    PexMessage msg;
    if (const auto added = doc.root().find("added").get_string()) msg.added = uncompact(*added);
    if (const auto dropped = doc.root().find("dropped").get_string()) msg.dropped = uncompact(*dropped);
    return msg;
}

} // namespace librats::bittorrent::ext
