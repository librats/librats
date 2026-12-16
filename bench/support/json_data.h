#pragma once

// ─────────────────────────────────────────────────────────────────────────────
//  json_data.h — deterministic JSON dataset generators shared by the timing
//  benchmark (bench_json.cpp) and the memory-footprint benchmark (bench_mem.cpp).
//
//  Every generator is seeded from a fixed constant so all runs — and both
//  executables — operate on byte-for-byte identical inputs. The datasets are
//  modelled on librats' real traffic plus a few general-purpose shapes (wide
//  objects, integer arrays, long strings, deep nesting).
// ─────────────────────────────────────────────────────────────────────────────

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace benchdata {

// Tiny deterministic PRNG so every run benches identical inputs.
struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed ? seed : 0x9E3779B97F4A7C15ull) {}
    uint64_t next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s;
    }
    uint32_t u32(uint32_t lo, uint32_t hi) {
        return lo + static_cast<uint32_t>(next() % (hi - lo + 1));
    }
    double unit() { return (next() >> 11) * (1.0 / 9007199254740992.0); }
};

struct Peer {
    std::string id;      // 40-hex node id
    std::string ip;
    int port;
    int64_t last_seen;
    double score;
    bool seed;
    std::string agent;
};

inline std::vector<Peer> make_peers(int n) {
    Rng rng(0xCAFEBABEull);
    std::vector<Peer> v;
    v.reserve(n);
    static const char* agents[] = {"librats/1.4", "rats-search/0.9", "libtorrent/2.0",
                                    "transmission/4.0"};
    for (int i = 0; i < n; ++i) {
        Peer p;
        char id[41];
        for (int k = 0; k < 40; ++k) id[k] = "0123456789abcdef"[rng.next() & 0xF];
        id[40] = '\0';
        p.id = id;
        char ip[24];
        std::snprintf(ip, sizeof ip, "%u.%u.%u.%u", rng.u32(1, 254), rng.u32(0, 255),
                      rng.u32(0, 255), rng.u32(1, 254));
        p.ip = ip;
        p.port = static_cast<int>(rng.u32(1024, 65535));
        p.last_seen = 1700000000ll + rng.next() % 30000000;
        p.score = rng.unit() * 100.0;
        p.seed = (rng.next() & 1) != 0;
        p.agent = agents[rng.next() % 4];
        v.push_back(std::move(p));
    }
    return v;
}

// Serialize the peer vector to a compact JSON array string (library-neutral).
inline std::string peers_to_json(const std::vector<Peer>& v) {
    std::string s = "[";
    char buf[96];
    for (std::size_t i = 0; i < v.size(); ++i) {
        const Peer& p = v[i];
        if (i) s += ',';
        s += "{\"id\":\"" + p.id + "\",\"ip\":\"" + p.ip + "\",\"port\":";
        std::snprintf(buf, sizeof buf, "%d", p.port);
        s += buf;
        s += ",\"last_seen\":";
        std::snprintf(buf, sizeof buf, "%lld", static_cast<long long>(p.last_seen));
        s += buf;
        s += ",\"score\":";
        std::snprintf(buf, sizeof buf, "%.6f", p.score);
        s += buf;
        s += ",\"seed\":";
        s += p.seed ? "true" : "false";
        s += ",\"agent\":\"" + p.agent + "\"}";
    }
    s += "]";
    return s;
}

// A small, deeply-typed config object — the shape librats serializes constantly.
inline std::string make_config_json() {
    return R"({"version":3,"node":{"id":"a1b2c3d4e5f6","listen_port":8443,
"max_peers":64,"encryption":true,"protocols":["noise_xx","plaintext"]},
"dht":{"enabled":true,"bootstrap":["router.bittorrent.com:6881",
"dht.transmissionbt.com:6881"],"k":8,"alpha":3},"nat":{"upnp":true,"natpmp":true,
"stun_servers":["stun.l.google.com:19302"]},"limits":{"send_hwm":8388608,
"establish_deadline_ms":15000,"reactor_threads":4}})";
}

// Float-heavy blob (canada.json style): an object holding a big coordinate array.
inline std::string make_numbers_json(int n) {
    Rng rng(0x1234567ull);
    std::string s = "{\"coordinates\":[";
    char buf[64];
    for (int i = 0; i < n; ++i) {
        if (i) s += ',';
        double lat = rng.unit() * 180.0 - 90.0;
        double lon = rng.unit() * 360.0 - 180.0;
        std::snprintf(buf, sizeof buf, "[%.10f,%.10f]", lat, lon);
        s += buf;
    }
    s += "]}";
    return s;
}

// String-heavy array with escapes and a Unicode escape on every element.
inline std::string make_strings_json(int n) {
    std::string s = "[";
    for (int i = 0; i < n; ++i) {
        if (i) s += ',';
        s += "\"line ";
        s += std::to_string(i);
        s += ":\\t\\\"quoted\\\"\\nand a \\u00e9 caf\\u00e9 \\\\ path\\\\to\\\\x\"";
    }
    s += "]";
    return s;
}

// Flat array of full-range signed 64-bit integers — isolates the integer
// conversion path (from_chars / to_chars) that the float blob never touches.
inline std::string make_integers_json(int n) {
    Rng rng(0xABCDEF01ull);
    std::string s = "[";
    char buf[32];
    for (int i = 0; i < n; ++i) {
        if (i) s += ',';
        int64_t v = static_cast<int64_t>(rng.next());  // spans negatives and >2^53
        std::snprintf(buf, sizeof buf, "%lld", static_cast<long long>(v));
        s += buf;
    }
    s += "]";
    return s;
}

// Array of long, escape-free strings (base64-like blobs — certs, payloads): the
// case the run-batching serializer/parser is built for, and the mirror image of
// the deliberately escape-heavy make_strings_json above.
inline std::string make_long_strings_json(int n, int len) {
    Rng rng(0x55AA55AAull);
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string s = "[";
    for (int i = 0; i < n; ++i) {
        if (i) s += ',';
        s += '"';
        for (int k = 0; k < len; ++k) s += alphabet[rng.next() & 63];
        s += '"';
    }
    s += "]";
    return s;
}

// One wide object whose key count is well past the lazy-index threshold, so the
// hash-backed lookup path (not just the small-object linear scan) is exercised.
inline std::string make_large_object_json(int n) {
    std::string s = "{";
    char buf[40];
    for (int i = 0; i < n; ++i) {
        if (i) s += ',';
        int klen = std::snprintf(buf, sizeof buf, "\"key_%d\":%d", i, i);
        s.append(buf, static_cast<std::size_t>(klen));
    }
    s += "}";
    return s;
}

// One wide object whose keys are deliberately LONG (well past libstdc++'s 15-char
// SSO buffer), so each key forces a heap-allocated std::string. This isolates the
// object-key insertion path: the parser builds the key once, then hands it to the
// object — moving it (current) vs copying it (pre-90ec5c4) is one heap allocation
// + memcpy per key saved, which short SSO keys (make_large_object_json) hide.
inline std::string make_long_key_object_json(int n, int keylen) {
    Rng rng(0x0BADF00Dull);
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
    std::string s = "{";
    char buf[32];
    for (int i = 0; i < n; ++i) {
        if (i) s += ',';
        s += '"';
        // Prefix keeps keys unique; the random tail pads each one past SSO length.
        int plen = std::snprintf(buf, sizeof buf, "field_%d_", i);
        s.append(buf, static_cast<std::size_t>(plen));
        for (int k = plen; k < keylen; ++k) s += alphabet[rng.next() % 63];
        s += "\":";
        int vlen = std::snprintf(buf, sizeof buf, "%d", i);
        s.append(buf, static_cast<std::size_t>(vlen));
    }
    s += "}";
    return s;
}

// The "kitchen sink": one big array of richly-mixed records, each combining every
// shape the other datasets isolate — long heap keys, nested objects, mixed-type
// arrays, escape/Unicode-heavy strings, long escape-free blobs, full-range int64,
// signed/exponent doubles, booleans and nulls. A single realistic worst case that
// exercises the parser, the serializer and the DOM all at once, so any path the
// hot-path commits touched shows up here under a mixed load instead of in isolation.
inline std::string make_kitchen_sink_json(int records) {
    Rng rng(0xDEADBEEFull);
    static const char b64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string s = "[";
    char buf[64];
    for (int i = 0; i < records; ++i) {
        if (i) s += ',';
        s += '{';

        // 1) a long, heap-allocated key carrying a full-range int64 value
        std::snprintf(buf, sizeof buf, "\"identifier_field_%08x_hash\":", static_cast<unsigned>(rng.next()));
        s += buf;
        std::snprintf(buf, sizeof buf, "%lld", static_cast<long long>(rng.next()));
        s += buf;

        // 2) escape- and Unicode-heavy string value under a long key
        s += ",\"display_label_with_long_key\":\"row ";
        s += std::to_string(i);
        s += ":\\t\\\"q\\\"\\n caf\\u00e9 \\\\ path\\\\to\"";

        // 3) nested object with its own long keys, doubles (signed + exponent)
        s += ",\"nested_metadata_object\":{\"coordinate_latitude\":";
        std::snprintf(buf, sizeof buf, "%.10f", rng.unit() * 180.0 - 90.0);
        s += buf;
        s += ",\"coordinate_longitude\":";
        std::snprintf(buf, sizeof buf, "%.10f", rng.unit() * 360.0 - 180.0);
        s += buf;
        s += ",\"scientific_value\":";
        std::snprintf(buf, sizeof buf, "%.6e", (rng.unit() - 0.5) * 1e9);
        s += buf;
        s += ",\"is_active_flag\":";
        s += (rng.next() & 1) ? "true" : "false";
        s += ",\"optional_field\":null}";

        // 4) mixed-type array: ints, a bool, a null, a long escape-free blob
        s += ",\"mixed_payload_array\":[";
        for (int k = 0; k < 6; ++k) {
            if (k) s += ',';
            std::snprintf(buf, sizeof buf, "%lld", static_cast<long long>(rng.next()));
            s += buf;
        }
        s += ",true,false,null,\"";
        for (int k = 0; k < 96; ++k) s += b64[rng.next() & 63];
        s += "\"]}";
    }
    s += "]";
    return s;
}

// A chain of nested objects {"n":{"n":{ … 0 … }}} — stresses the recursive
// descent and the dump recursion (depth stays under the parser's 1000 guard).
inline std::string make_deep_json(int depth) {
    std::string s;
    for (int i = 0; i < depth; ++i) s += "{\"n\":";
    s += "0";
    for (int i = 0; i < depth; ++i) s += "}";
    return s;
}

// ── One deliberately nasty document ──────────────────────────────────────────
//
// A single deeply-nested, heterogeneous tree mixing everything a real payload
// throws at a DOM at once: recursive regions → nodes, large numeric series,
// every scalar kind (huge uint64, negative, float, bool, null), escape/Unicode
// strings interleaved with clean ones, wide tag objects, mixed-type arrays.
// About 3.8 MB; depth 6, fanout 3 → 729 leaf regions of 4 nodes each. Built
// directly as text, so parse() is what is under test and every library parses
// byte-identical input.
namespace complex_doc {

// A tiny deterministic PRNG so the document is identical every run.
struct ComplexRng {
    uint64_t s;
    explicit ComplexRng(uint64_t seed) : s(seed ? seed : 0x9e3779b97f4a7c15ull) {}
    uint64_t next() { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }
    int range(int lo, int hi) { return lo + static_cast<int>(next() % static_cast<uint64_t>(hi - lo + 1)); }
    double unit() { return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0); }
};

inline void emit_escaped_name(std::string& out, ComplexRng& r, int idx) {
    // Half the strings carry escapes / unicode, half are clean — exercises both
    // the fast escape-free run and the slow escape path.
    // UTF-8 spelled as bytes: "αβγ", "区域", "naïve" (u8"" is char8_t since C++20).
    static const char* unicodes[] = {"\xCE\xB1\xCE\xB2\xCE\xB3", "\xE5\x8C\xBA\xE5\x9F\x9F",
                                     "na\xC3\xAFve", "emoji\\u2764"};
    if (idx % 2 == 0) {
        out += "\"node-";
        out += std::to_string(idx);
        out += "/path\\twith\\ttabs and \\\"quotes\\\" ";
        out += unicodes[r.range(0, 3)];
        out += '"';
    } else {
        out += "\"node_";
        out += std::to_string(idx);
        out += "_clean_ascii_identifier\"";
    }
}

// One leaf node: a wide-ish object with mixed scalars, a big numeric series,
// a tag map (wide object), and a small mixed-type array.
inline void emit_node(std::string& out, ComplexRng& r, int id, int series_len, int tag_count) {
    out += '{';
    out += "\"id\":"; out += std::to_string(id);
    out += ",\"uuid\":\""; for (int i = 0; i < 4; ++i) { char b[9]; std::snprintf(b, sizeof b, "%08x", static_cast<unsigned>(r.next())); out += b; } out += '"';
    out += ",\"name\":"; emit_escaped_name(out, r, id);
    out += ",\"active\":"; out += (r.range(0, 1) ? "true" : "false");
    out += ",\"parent\":"; if (id == 0) out += "null"; else out += std::to_string(id - 1);
    out += ",\"big_counter\":"; out += std::to_string(9000000000000000000ull + static_cast<uint64_t>(r.next() >> 4)); // huge uint64
    out += ",\"signed_delta\":"; out += std::to_string(-(r.range(1, 1000000)));                                        // negative
    out += ",\"ratio\":"; { char b[32]; std::snprintf(b, sizeof b, "%.12g", r.unit() * 1e6 - 5e5); out += b; }          // float
    // big numeric series array (alternating int / float)
    out += ",\"series\":[";
    for (int i = 0; i < series_len; ++i) {
        if (i) out += ',';
        if (i & 1) { char b[32]; std::snprintf(b, sizeof b, "%.9g", r.unit() * 1e3); out += b; }
        else out += std::to_string(r.range(-100000, 100000));
    }
    out += ']';
    // wide tag object (hash-index path)
    out += ",\"tags\":{";
    for (int i = 0; i < tag_count; ++i) {
        if (i) out += ',';
        out += "\"tag_key_"; out += std::to_string(i); out += "\":";
        switch (i % 4) {
            case 0: out += '"'; out += "v"; out += std::to_string(r.next() % 1000); out += '"'; break;
            case 1: out += std::to_string(r.range(0, 1 << 20)); break;
            case 2: out += (r.range(0, 1) ? "true" : "false"); break;
            default: { char b[24]; std::snprintf(b, sizeof b, "%.6g", r.unit()); out += b; } break;
        }
    }
    out += '}';
    // small mixed-type array: scalar, array, object cheek by jowl
    out += ",\"mixed\":[";
    out += std::to_string(r.range(0, 9)); out += ",\"s\",[1,2,[3,[4,5]]],{\"k\":null,\"f\":";
    { char b[24]; std::snprintf(b, sizeof b, "%.4g", r.unit()); out += b; } out += "}]";
    out += '}';
}

// Recursive container: a region holds metadata, a big array of child regions
// (until depth runs out), and at the bottom a fan of leaf nodes.
inline void emit_region(std::string& out, ComplexRng& r, int depth, int& node_id,
                 int fanout, int leaf_per_region, int series_len, int tag_count) {
    out += '{';
    out += "\"level\":"; out += std::to_string(depth);
    out += ",\"label\":\"region-L"; out += std::to_string(depth); out += "\"";
    out += ",\"coord\":["; { for (int i = 0; i < 3; ++i) { if (i) out += ','; char b[24]; std::snprintf(b, sizeof b, "%.8g", r.unit() * 360 - 180); out += b; } } out += ']';
    out += ",\"flags\":[true,false,null,true,";
    out += std::to_string(r.range(0, 255)); out += "]";

    if (depth > 0) {
        out += ",\"children\":[";
        for (int i = 0; i < fanout; ++i) {
            if (i) out += ',';
            emit_region(out, r, depth - 1, node_id, fanout, leaf_per_region, series_len, tag_count);
        }
        out += ']';
    } else {
        out += ",\"nodes\":[";
        for (int i = 0; i < leaf_per_region; ++i) {
            if (i) out += ',';
            emit_node(out, r, node_id++, series_len, tag_count);
        }
        out += ']';
    }
    out += '}';
}

inline std::string build_complex_document(int depth, int fanout, int leaf_per_region,
                                   int series_len, int tag_count) {
    ComplexRng r(0xC0FFEEull);
    std::string out;
    out.reserve(4u * 1024 * 1024);
    out += '{';
    out += "\"schema\":\"librats.complex.v1\",";
    out += "\"generated_unix\":1750000000000,";
    out += "\"meta\":{\"depth\":"; out += std::to_string(depth);
    out += ",\"fanout\":"; out += std::to_string(fanout);
    out += ",\"pi\":3.141592653589793,\"big\":18446744073709551615,";
    out += "\"note\":\"mixed \\u2603 snowman / tab\\there / quote\\\" end\"},";
    out += "\"root\":";
    int node_id = 0;
    emit_region(out, r, depth, node_id, fanout, leaf_per_region, series_len, tag_count);
    out += '}';
    return out;
}

}  // namespace complex_doc

inline std::string make_complex_json() {
    return complex_doc::build_complex_document(/*depth*/ 6, /*fanout*/ 3, /*leaf_per_region*/ 4,
                                               /*series_len*/ 64, /*tag_count*/ 24);
}

}  // namespace benchdata
