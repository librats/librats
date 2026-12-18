// ─────────────────────────────────────────────────────────────────────────────
//  bench_bencode.cpp — bencode as the DHT and BitTorrent use it: degitx::bencode
//  (librats since step 1.8) against the BencodeValue tree it replaced
//  (baseline/stable_bencode, baseline/stable_krpc).
//
//  KRPC: a datagram decoded into a KrpcMessage, and a KrpcMessage encoded, the
//  whole KrpcProtocol path on both sides. Metainfo: a .torrent of 1000 files
//  decoded and walked the way TorrentInfo reads it (the old TorrentInfo is not
//  kept, so this one compares the bencode layer), and TorrentInfo::from_bytes
//  itself for the record.
//
//  Names: <operation><variant>/<case>, e.g. krpc_decode<librats>/reply.
// ─────────────────────────────────────────────────────────────────────────────

#include "framework/bench.h"
#include "baseline/stable_bencode.h"
#include "baseline/stable_krpc.h"

#include "librats/bittorrent/torrent_info.h"
#include "librats/dht/krpc.h"

#include <degitx/bencode/bencode.hpp>

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

using bench::do_not_optimize;
using librats::Address;
using librats::KrpcMessage;
using librats::KrpcNode;
using librats::KrpcProtocol;
using librats::NodeId;

namespace bencode = degitx::bencode;

namespace {

// Deterministic filler bytes.
std::string bytes(std::uint64_t seed, std::size_t n) {
    std::string s(n, '\0');
    for (auto& c : s) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        c = char(seed >> 56);
    }
    return s;
}

NodeId id(std::uint64_t seed) {
    const std::string b = bytes(seed, 20);
    NodeId out{};
    for (std::size_t i = 0; i < out.size(); ++i) out[i] = std::uint8_t(b[i]);
    return out;
}

// What a DHT node sends and receives most: a get_peers query, and a reply with
// a token, 8 contacts and 8 peers, carrying the requester's address (BEP 42).
KrpcMessage query() {
    KrpcMessage q = KrpcProtocol::create_get_peers_query(bytes(1, 2), id(2), id(3));
    q.want = {"n4"};
    return q;
}

KrpcMessage reply() {
    std::vector<KrpcNode> nodes;
    std::vector<Address> peers;
    for (int i = 0; i < 8; ++i) {
        nodes.emplace_back(id(10 + i), Address("10.1.2." + std::to_string(i + 1), 0).ip,
                           std::uint16_t(6881 + i));
        peers.emplace_back("10.9.8." + std::to_string(i + 1), std::uint16_t(51413 + i));
    }
    KrpcMessage r = KrpcProtocol::create_get_peers_response(bytes(4, 2), id(5), peers, bytes(6, 8));
    r.nodes = nodes;
    r.external_ip = Address("203.0.113.7", 0).ip;
    r.external_port = 40000;
    return r;
}

// A .torrent with 1000 files of about 40 KB in 10 directories, 1 MiB pieces.
std::string metainfo() {
    constexpr std::int64_t kPieceLength = 1 << 20;
    std::int64_t total = 0;
    for (int i = 0; i < 1000; ++i) total += 40000 + i;
    const auto pieces = std::size_t((total + kPieceLength - 1) / kPieceLength);
    std::string out;
    bencode::Writer w(out);
    w.begin_dict();
    w.key("announce");      w.value("udp://tracker.example.org:6969/announce");
    w.key("creation date"); w.value(1700000000);
    w.key("info");
    w.begin_dict();
    w.key("files");
    w.begin_list();
    for (int i = 0; i < 1000; ++i) {
        w.begin_dict();
        w.key("length"); w.value(40000 + i);
        w.key("path");
        w.begin_list();
        w.value("dir" + std::to_string(i / 100));
        w.value("file number " + std::to_string(i) + ".bin");
        w.end_list();
        w.end_dict();
    }
    w.end_list();
    w.key("name");         w.value("collection");
    w.key("piece length"); w.value(kPieceLength);
    w.key("pieces");       w.value(bytes(30, pieces * 20));
    w.end_dict();
    w.end_dict();
    return out;
}

// The fields TorrentInfo reads, summed so nothing is optimized away.
std::size_t walk_stable(const librats_stable::BencodeValue& root) {
    std::size_t total = 0;
    const auto* info = root.find("info");
    if (!info) return 0;
    for (const char* key : {"name", "pieces"})
        if (const auto* v = info->find(key); v && v->is_string()) total += v->as_string().size();
    if (const auto* files = info->find("files"); files && files->is_list()) {
        for (const auto& f : files->as_list()) {
            if (const auto* l = f.find("length"); l && l->is_integer()) total += std::size_t(l->as_integer());
            if (const auto* p = f.find("path"); p && p->is_list())
                for (const auto& part : p->as_list())
                    if (part.is_string()) total += part.as_string().size();
        }
    }
    return total;
}

std::size_t walk_degitx(const bencode::Node& root) {
    const bencode::Node info = root.find("info");
    std::size_t total = info.raw().size();  // the info-hash input; the old code scanned for it again
    total += info.find("name").get_string().value_or("").size();
    total += info.find("pieces").get_string().value_or("").size();
    for (const bencode::Node f : info.find("files").elements()) {
        total += std::size_t(f.find("length").get_integer().value_or(0));
        for (const bencode::Node part : f.find("path").elements())
            total += part.get_string().value_or("").size();
    }
    return total;
}

bool same(const KrpcMessage& a, const KrpcMessage& b) {
    if (a.type != b.type || a.transaction_id != b.transaction_id || a.query_type != b.query_type ||
        a.sender_id != b.sender_id || a.info_hash != b.info_hash || a.token != b.token ||
        a.want != b.want || a.response_id != b.response_id || a.peers.size() != b.peers.size() ||
        a.nodes.size() != b.nodes.size() || a.external_ip != b.external_ip ||
        a.external_port != b.external_port)
        return false;
    for (std::size_t i = 0; i < a.peers.size(); ++i)
        if (a.peers[i] != b.peers[i]) return false;
    for (std::size_t i = 0; i < a.nodes.size(); ++i)
        if (a.nodes[i].id != b.nodes[i].id || a.nodes[i].ip != b.nodes[i].ip ||
            a.nodes[i].port != b.nodes[i].port)
            return false;
    return true;
}

/// Both sides must write the same bytes and read back the same message, or the
/// numbers below compare different work.
bool check(const KrpcMessage& m) {
    const std::vector<std::uint8_t> ours = KrpcProtocol::encode_message(m);
    if (librats_stable::krpc_encode(m) != ours) {
        std::fprintf(stderr, "check failed: the encoders disagree\n");
        return false;
    }
    const auto old_decoded = librats_stable::krpc_decode(ours);
    const auto new_decoded = KrpcProtocol::decode_message(ours);
    if (!old_decoded || !new_decoded || !same(*old_decoded, *new_decoded) || !same(m, *new_decoded)) {
        std::fprintf(stderr, "check failed: the decoders disagree\n");
        return false;
    }
    return true;
}

} // namespace

int main(int argc, char** argv) {
    bench::init(argc, argv);
    bench::banner("degitx::bencode (librats) vs the BencodeValue tree it replaced (stable)",
                  "KRPC through KrpcProtocol on both sides; metainfo at the bencode layer");

    const KrpcMessage q = query();
    const KrpcMessage r = reply();
    if (!check(q) || !check(r)) return 1;
    const std::vector<std::uint8_t> q_bytes = KrpcProtocol::encode_message(q);
    const std::vector<std::uint8_t> r_bytes = KrpcProtocol::encode_message(r);
    // A reply cut short: the hostile-input path (the old decoder threw and caught).
    const std::vector<std::uint8_t> r_cut(r_bytes.begin(), r_bytes.end() - 3);
    const std::string torrent = metainfo();
    const librats::Bytes torrent_bytes(torrent.begin(), torrent.end());
    if (!librats::bittorrent::TorrentInfo::from_bytes(torrent_bytes)) {
        std::fprintf(stderr, "check failed: the metainfo does not parse\n");
        return 1;
    }

    bench::Bench b;

    b.group("KRPC decode · get_peers query (" + std::to_string(q_bytes.size()) + " B)",
            "krpc_decode/query").bytes(double(q_bytes.size()));
    b.run("stable", [&] { auto m = librats_stable::krpc_decode(q_bytes); do_not_optimize(m); });
    b.run("librats", [&] { auto m = KrpcProtocol::decode_message(q_bytes); do_not_optimize(m); });

    b.group("KRPC decode · get_peers reply, 8 nodes + 8 peers (" + std::to_string(r_bytes.size()) +
                " B)",
            "krpc_decode/reply").bytes(double(r_bytes.size()));
    b.run("stable", [&] { auto m = librats_stable::krpc_decode(r_bytes); do_not_optimize(m); });
    b.run("librats", [&] { auto m = KrpcProtocol::decode_message(r_bytes); do_not_optimize(m); });

    b.group("KRPC reject · the same reply, truncated", "krpc_reject/reply");
    b.run("stable", [&] { auto m = librats_stable::krpc_decode(r_cut); do_not_optimize(m); });
    b.run("librats", [&] { auto m = KrpcProtocol::decode_message(r_cut); do_not_optimize(m); });

    b.group("KRPC encode · get_peers query", "krpc_encode/query");
    b.run("stable", [&] { auto out = librats_stable::krpc_encode(q); do_not_optimize(out); });
    b.run("librats", [&] { auto out = KrpcProtocol::encode_message(q); do_not_optimize(out); });

    b.group("KRPC encode · get_peers reply, 8 nodes + 8 peers", "krpc_encode/reply");
    b.run("stable", [&] { auto out = librats_stable::krpc_encode(r); do_not_optimize(out); });
    b.run("librats", [&] { auto out = KrpcProtocol::encode_message(r); do_not_optimize(out); });

    b.group("Metainfo decode + walk · 1000 files (" + std::to_string(torrent.size() / 1024) + " KiB)",
            "metainfo_read/files1000").bytes(double(torrent.size()));
    b.run("stable", [&] {
        auto v = librats_stable::bencode::try_decode(torrent);
        std::size_t n = v ? walk_stable(*v) : 0;
        do_not_optimize(n);
    });
    bencode::Document doc;
    b.run("librats", [&] {
        std::size_t n = bencode::decode(torrent, doc) ? walk_degitx(doc.root()) : 0;
        do_not_optimize(n);
    });

    b.group("TorrentInfo::from_bytes · 1000 files", "torrent_parse/files1000").bytes(double(torrent.size()));
    b.run("librats", [&] {
        auto ti = librats::bittorrent::TorrentInfo::from_bytes(torrent_bytes);
        do_not_optimize(ti);
    });
    return 0;
}
