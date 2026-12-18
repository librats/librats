#include "librats/bittorrent/torrent_info.h"

#include "librats/bittorrent/magnet_uri.h"
#include "librats/crypto/digest.h"
#include "librats/util/fs.h"

#include <degitx/bencode/bencode.hpp>

#include <cctype>
#include <cstddef>
#include <cstring>
#include <span>
#include <string_view>

namespace librats::bittorrent {

namespace {

using degitx::bencode::Node;

/// A path component is safe if it is non-empty, not "." / ".." and free of
/// separators / NULs — guarding the disk layer against traversal.
bool safe_component(std::string_view c) {
    if (c.empty() || c == "." || c == "..") return false;
    return c.find('/') == std::string_view::npos && c.find('\\') == std::string_view::npos
        && c.find('\0') == std::string_view::npos;
}

std::span<const std::uint8_t> as_span(const Bytes& b) { return b; }

} // namespace

bool TorrentInfo::parse_info_dict(const Node& info, TorrentParseError* err) {
    auto fail = [&](const char* m) { if (err) err->message = m; return false; };

    const auto name         = info.find("name").get_string();
    const auto piece_length = info.find("piece length").get_integer();
    const auto pieces       = info.find("pieces").get_string();
    if (!name || !piece_length || !pieces) return fail("info dict missing name/piece length/pieces");
    if (*piece_length <= 0 || *piece_length > (1 << 30)) return fail("invalid piece length");
    if (pieces->size() % kInfoHashSize != 0) return fail("pieces string not a multiple of 20");
    if (!safe_component(*name)) return fail("unsafe torrent name");

    FileStorage files;
    files.set_piece_length(std::uint32_t(*piece_length));
    files.set_name(std::string(*name));

    if (const Node file_list = info.find("files"); file_list.is_list()) {
        // Multi-file: each entry has a length and a path component list.
        for (const Node entry : file_list.elements()) {
            const auto length = entry.find("length").get_integer();
            const Node path   = entry.find("path");
            if (!length || *length < 0 || !path.is_list()) return fail("bad file entry");
            std::string rel(*name);
            for (const Node comp : path.elements()) {
                const auto part = comp.get_string();
                if (!part || !safe_component(*part)) return fail("unsafe file path");
                rel += '/';
                rel += *part;
            }
            if (!files.add_file(std::move(rel), *length)) return fail("file size overflow");
        }
    } else {
        // Single-file: the info dict itself carries the length.
        const auto length = info.find("length").get_integer();
        if (!length || *length < 0) return fail("single-file torrent missing length");
        if (!files.add_file(std::string(*name), *length)) return fail("file size overflow");
    }

    // The piece-hash count must match the file layout exactly.
    if (pieces->size() / kInfoHashSize != files.num_pieces()) return fail("piece count mismatch");

    files_        = std::move(files);
    name_         = *name;
    piece_hashes_.assign(pieces->begin(), pieces->end());
    is_private_   = info.find("private").get_integer().value_or(0) == 1;
    has_metadata_ = true;
    return true;
}

std::optional<TorrentInfo> TorrentInfo::from_info_dict(const Bytes& info_dict_bytes,
                                                       const InfoHash& expected,
                                                       TorrentParseError* err) {
    auto doc = degitx::bencode::decode(as_span(info_dict_bytes));
    if (!doc) { if (err) err->message = doc.error().message(); return std::nullopt; }
    TorrentInfo ti;
    if (!ti.parse_info_dict(doc->root(), err)) return std::nullopt;
    ti.info_dict_bytes_ = info_dict_bytes;
    ti.info_hash_       = sha1(info_dict_bytes);
    if (!is_all_zero(expected) && ti.info_hash_ != expected) {
        if (err) err->message = "info-hash mismatch";
        return std::nullopt;
    }
    return ti;
}

std::optional<TorrentInfo> TorrentInfo::from_bytes(const Bytes& data, TorrentParseError* err) {
    auto doc = degitx::bencode::decode(as_span(data));
    if (!doc) { if (err) err->message = doc.error().message(); return std::nullopt; }
    const Node root = doc->root();
    if (!root.is_dict()) { if (err) err->message = "torrent is not a dict"; return std::nullopt; }

    const Node info = root.find("info");
    if (!info.is_dict()) { if (err) err->message = "missing info dict"; return std::nullopt; }

    TorrentInfo ti;
    if (!ti.parse_info_dict(info, err)) return std::nullopt;

    // The info-hash is the SHA-1 of the info value's bytes exactly as they are in the
    // file: re-encoding a non-canonical one would give another hash.
    const std::span<const std::byte> info_bytes = info.raw();
    const auto* first = reinterpret_cast<const std::uint8_t*>(info_bytes.data());
    ti.info_dict_bytes_.assign(first, first + info_bytes.size());
    ti.info_hash_ = sha1(ti.info_dict_bytes_);

    // Optional top-level fields.
    auto text = [&](const char* key, std::string& field) {
        if (const auto v = root.find(key).get_string()) field = *v;
    };
    text("announce", ti.announce_);
    text("comment", ti.comment_);
    text("created by", ti.created_by_);
    if (const auto cd = root.find("creation date").get_integer()) ti.creation_date_ = *cd;

    for (const Node tier : root.find("announce-list").elements()) {
        TrackerTier t;
        for (const Node url : tier.elements())
            if (const auto u = url.get_string()) t.emplace_back(*u);
        if (!t.empty()) ti.announce_list_.push_back(std::move(t));
    }

    const Node url_list = root.find("url-list");  // web seeds (BEP 19)
    if (const auto u = url_list.get_string()) ti.web_seeds_.emplace_back(*u);
    for (const Node url : url_list.elements())
        if (const auto u = url.get_string()) ti.web_seeds_.emplace_back(*u);

    for (const Node node : root.find("nodes").elements()) {
        const auto host = node.at(0).get_string();
        const auto port = node.at(1).get_integer();
        if (node.size() != 2 || !host || !port || *port <= 0 || *port > 65535) continue;
        ti.dht_nodes_.push_back(DhtNode{std::string(*host), std::uint16_t(*port)});
    }

    return ti;
}

std::optional<TorrentInfo> TorrentInfo::from_file(const std::string& path, TorrentParseError* err) {
    std::size_t size = 0;
    void* buf = read_file_binary(path.c_str(), &size);
    if (!buf) { if (err) err->message = "cannot read file"; return std::nullopt; }
    Bytes data(static_cast<std::uint8_t*>(buf), static_cast<std::uint8_t*>(buf) + size);
    free_file_buffer(buf);
    return from_bytes(data, err);
}

std::optional<TorrentInfo> TorrentInfo::from_magnet(const std::string& uri, TorrentParseError* err) {
    auto magnet = MagnetUri::parse(uri);
    if (!magnet) { if (err) err->message = "invalid magnet uri"; return std::nullopt; }

    TorrentInfo ti;
    ti.info_hash_    = magnet->info_hash;
    ti.name_         = magnet->display_name;
    ti.web_seeds_    = magnet->web_seeds;
    ti.has_metadata_ = false;  // file list & piece hashes still need fetching
    for (const auto& tr : magnet->trackers) ti.announce_list_.push_back({tr});
    if (!ti.announce_list_.empty() && !ti.announce_list_.front().empty())
        ti.announce_ = ti.announce_list_.front().front();
    return ti;
}

bool TorrentInfo::set_metadata(const Bytes& info_dict_bytes) {
    auto completed = from_info_dict(info_dict_bytes, info_hash_, nullptr);
    if (!completed) return false;
    // Preserve discovery fields learned from the magnet; adopt the parsed payload.
    files_           = std::move(completed->files_);
    piece_hashes_    = std::move(completed->piece_hashes_);
    info_dict_bytes_ = std::move(completed->info_dict_bytes_);
    is_private_      = completed->is_private_;
    if (name_.empty()) name_ = completed->name_;
    has_metadata_    = true;
    return true;
}

std::array<std::uint8_t, 20> TorrentInfo::piece_hash(std::uint32_t index) const {
    std::array<std::uint8_t, 20> out{};
    const std::size_t off = std::size_t(index) * kInfoHashSize;
    if (off + kInfoHashSize <= piece_hashes_.size())
        std::memcpy(out.data(), piece_hashes_.data() + off, kInfoHashSize);
    return out;
}

std::vector<std::string> TorrentInfo::all_trackers() const {
    std::vector<std::string> all;
    if (!announce_.empty()) all.push_back(announce_);
    for (const auto& tier : announce_list_)
        for (const auto& url : tier)
            if (url != announce_) all.push_back(url);
    return all;
}

std::string TorrentInfo::to_magnet_uri(bool include_trackers) const {
    std::string uri = "magnet:?xt=urn:btih:" + to_hex(info_hash_);
    if (!name_.empty()) {
        uri += "&dn=";
        // Percent-encode anything that isn't an unreserved URI character.
        for (const char ch : name_) {
            const auto c = static_cast<unsigned char>(ch);
            if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
                uri += char(c);
            } else {
                static const char hex[] = "0123456789ABCDEF";
                uri += '%';
                uri += hex[c >> 4];
                uri += hex[c & 0x0F];
            }
        }
    }
    if (include_trackers)
        for (const auto& tr : all_trackers()) uri += "&tr=" + tr;
    return uri;
}

} // namespace librats::bittorrent
