// bench_dht.cpp — librats' DHT keyspace primitives against the equivalent
// libtorrent algorithms.
//
// Real libtorrent cannot be linked here (it pulls in Boost.Asio and the whole
// session machinery), so the "libtorrent" side is a faithful, standalone re-port
// of reference/kademlia/node_id.cpp + sha1_hash.hpp, kept in libtorrent's
// *native* representation (a 160-bit id as 5×uint32, like digest32) so the
// comparison is not rigged in librats' favour. Where libtorrent is modelled
// favourably (skipping the byte swap digest32::operator< does), it is noted —
// that only makes librats' wins conservative.

#include "framework/bench.h"
#include "librats/dht/id.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <random>
#include <vector>

using librats::dht::NodeId;
using librats::dht::closer_to;
using librats::dht::shared_prefix_bits;

// ---------------------------------------------------------------------------
// libtorrent-equivalent primitives, native 5×uint32 representation.
// Source: reference/kademlia/node_id.cpp (distance / compare_ref / distance_exp)
//         reference/sha1_hash.hpp        (operator^ / operator< / count_leading_zeroes)
// ---------------------------------------------------------------------------
namespace ltref {

struct Id { std::array<uint32_t, 5> w; };  // digest32<160>::m_number

// digest32::operator^ — returns a full materialised copy.
inline Id xor_(const Id& a, const Id& b) {
    Id d;
    for (int i = 0; i < 5; ++i) d.w[i] = a.w[i] ^ b.w[i];
    return d;
}

// node_id.cpp compare_ref: materialise BOTH distances, then digest32::operator<.
// (We compare words directly, i.e. WITHOUT the network_to_host swap the real
// operator< performs — a deliberate handicap *in libtorrent's favour*.)
inline bool compare_ref(const Id& n1, const Id& n2, const Id& ref) {
    const Id lhs = xor_(n1, ref);
    const Id rhs = xor_(n2, ref);
    for (int i = 0; i < 5; ++i)
        if (lhs.w[i] != rhs.w[i]) return lhs.w[i] < rhs.w[i];
    return false;
}

// node_id.cpp distance_exp = max(159 - count_leading_zeroes(distance), 0).
// count_leading_zeroes over the 5-word array, using a hardware CLZ per word.
inline int clz_array(const Id& d) {
    int n = 0;
    for (int i = 0; i < 5; ++i) {
        if (d.w[i] == 0) { n += 32; continue; }
#if defined(__GNUC__) || defined(__clang__)
        return n + __builtin_clz(d.w[i]);
#else
        uint32_t v = d.w[i];
        while ((v & 0x80000000u) == 0) { ++n; v <<= 1; }
        return n;
#endif
    }
    return n;
}
inline int distance_exp(const Id& a, const Id& b) {
    return std::max(159 - clz_array(xor_(a, b)), 0);
}

// Same 160 random bits, expressed in libtorrent's word layout (big-endian words,
// matching how digest32 stores them so distances line up byte-for-byte).
inline Id from_node_id(const NodeId& id) {
    Id out{};
    for (int i = 0; i < 5; ++i)
        out.w[i] = (uint32_t(id[i * 4]) << 24) | (uint32_t(id[i * 4 + 1]) << 16)
                 | (uint32_t(id[i * 4 + 2]) << 8) | uint32_t(id[i * 4 + 3]);
    return out;
}

} // namespace ltref

int main(int argc, char** argv) {
    bench::init(argc, argv);

    std::mt19937_64 rng(0xC0FFEE);  // fixed seed → reproducible
    std::uniform_int_distribution<int> byte(0, 255);
    auto rand_id = [&] {
        NodeId id;
        for (auto& b : id) b = static_cast<uint8_t>(byte(rng));
        return id;
    };

    bench::banner("librats DHT keyspace primitives vs libtorrent's",
                  "libtorrent side: a standalone re-port of reference/kademlia, native 5x uint32");
    bench::Bench b;
    uint64_t acc = 0;

    // Inputs far larger than the caches, walked in order: what a lookup sees.
    constexpr std::size_t N = 1u << 20;
    std::vector<NodeId>    a(N), c(N), t(N);
    std::vector<ltref::Id> la(N), lc(N), lt(N);
    for (std::size_t i = 0; i < N; ++i) {
        a[i] = rand_id(); c[i] = rand_id(); t[i] = rand_id();
        la[i] = ltref::from_node_id(a[i]);
        lc[i] = ltref::from_node_id(c[i]);
        lt[i] = ltref::from_node_id(t[i]);
    }
    std::size_t i = 0;

    // The hot comparator of every lookup and bucket.
    b.group("Closer to a target · one comparison", "closer_to");
    b.run("librats", [&] { acc += closer_to(a[i], c[i], t[i]); i = (i + 1) & (N - 1); });
    b.run("libtorrent", [&] { acc += ltref::compare_ref(la[i], lc[i], lt[i]); i = (i + 1) & (N - 1); });

    b.group("Shared prefix length · one pair", "prefix_bits");
    b.run("librats", [&] { acc += shared_prefix_bits(a[i], c[i]); i = (i + 1) & (N - 1); });
    b.run("libtorrent", [&] { acc += ltref::distance_exp(la[i], lc[i]); i = (i + 1) & (N - 1); });

    // Building a sorted candidate list of M nodes: librats' two linear passes vs
    // libtorrent's binary search vs one merged linear pass. The comparator is the
    // same in all three, so this isolates scan vs bisection.
    auto insert_linear_2pass = [](std::vector<NodeId>& v, const NodeId& id, const NodeId& target) {
        for (const NodeId& x : v) if (x == id) return;                     // dedup pass
        std::size_t pos = 0;
        while (pos < v.size() && closer_to(v[pos], id, target)) ++pos;     // position pass
        v.insert(v.begin() + static_cast<std::ptrdiff_t>(pos), id);
    };
    auto insert_lower_bound = [](std::vector<NodeId>& v, const NodeId& id, const NodeId& target) {
        auto it = std::lower_bound(v.begin(), v.end(), id,
            [&](const NodeId& x, const NodeId& y) { return closer_to(x, y, target); });
        if (it == v.end() || *it != id) v.insert(it, id);
    };
    auto insert_linear_1pass = [](std::vector<NodeId>& v, const NodeId& id, const NodeId& target) {
        std::size_t pos = 0;
        while (pos < v.size() && closer_to(v[pos], id, target)) ++pos;
        if (pos < v.size() && v[pos] == id) return;                         // dedup at pos
        v.insert(v.begin() + static_cast<std::ptrdiff_t>(pos), id);
    };

    for (int M : {16, 128, 1024}) {
        const NodeId target = rand_id();
        std::vector<std::vector<NodeId>> sets(64);
        for (auto& s : sets) { s.reserve(M); for (int k = 0; k < M; ++k) s.push_back(rand_id()); }
        std::vector<NodeId> v;
        v.reserve(M);
        std::size_t next = 0;
        auto build = [&](auto&& insert) {
            return [&, insert] {
                const auto& s = sets[next++ & 63];
                v.clear();
                for (const NodeId& id : s) insert(v, id, target);
                acc += v.front()[0];
            };
        };
        b.group("Sorted insert · list of " + std::to_string(M) + " nodes",
                "sorted_insert/m:" + std::to_string(M)).items(M);
        b.run("linear, 2 passes (librats)", "linear_2pass", build(insert_linear_2pass));
        b.run("lower_bound (libtorrent)", "lower_bound", build(insert_lower_bound));
        b.run("linear, 1 pass", "linear_1pass", build(insert_linear_1pass));
    }

    b.report();
    bench::do_not_optimize(acc);
    return 0;
}
