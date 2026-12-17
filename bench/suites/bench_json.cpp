// ─────────────────────────────────────────────────────────────────────────────
//  bench_json.cpp — the JSON librats uses (degitx::json since step 1.6)
//  against the reference DOM libraries (nlohmann::json, RapidJSON) and against
//  librats::Json, which it replaced (baseline/stable_json), over parse, serialize, DOM building, field access,
//  keyed lookup, rejecting malformed input, and one deliberately nasty
//  document end to end.
//
//  All of them are mutable DOM libraries, so the comparison is like for like
//  (unlike lazy/SAX parsers such as simdjson). The reference libraries are
//  optional: whichever the build found become extra variants.
//
//  Names: <operation><library>/<dataset>, e.g. parse<librats>/peers.
// ─────────────────────────────────────────────────────────────────────────────

#include "framework/bench.h"
#include "support/json_data.h"
#include "support/json_libs.h"

#include <cstdio>
#include <utility>
#include <string>
#include <vector>

using bench::do_not_optimize;
using namespace benchdata;
using namespace jsonlibs;

namespace {

struct Dataset {
    const char* key;
    const char* what;
    std::string src;
};

// Libraries with their own way of receiving a message (librats: a stack arena), and those
// whose adapter can build the small message the send benchmark writes.
template <class L>
concept HasReceive = requires(const std::string& s) { L::receive(s); };
template <class L>
concept HasChat = requires(const std::string& s) { L::chat(s, 7); };

// Function templates rather than `if constexpr` in the suite's lambdas: MSVC still checks the
// discarded branch of an `if constexpr` inside a lambda nested in a generic lambda.
template <class L>
void run_receive(bench::Bench& b, const std::string& src) {
    if constexpr (HasReceive<L>)
        b.run(L::name, [&] { L::receive(src); });
    else
        b.run(L::name, [&] { auto j = L::parse(src); do_not_optimize(j); });
}
template <class L>
void run_send(bench::Bench& b, const std::string& text) {
    if constexpr (HasChat<L>)
        b.run(L::name, [&] { auto s = L::chat(text, 7); do_not_optimize(s); });
}

/// Parse with every library, walk it, and check librats round-trips. If this
/// fails the numbers below are meaningless, so it runs first and stops the suite.
bool check_complex(const std::string& src) {
    const Librats::Dom j   = Librats::parse(src);
    const std::string  out = Librats::text(j);
    const Librats::Dom j2  = Librats::parse(out);
    if (!(j == j2) || out != Librats::text(j2)) {
        std::fprintf(stderr, "bench_json: librats does not round-trip the complex document\n");
        return false;
    }
    Acc mine;
    Librats::walk(j, mine);
    bool same = true;
    each_lib([&](auto lib) {
        using L = decltype(lib);
        const auto d = L::parse(src);
        Acc        a;
        L::walk(d, a);
        if (a.ints != mine.ints || a.bools != mine.bools || a.nulls != mine.nulls) {
            std::fprintf(stderr, "bench_json: %s reads the complex document differently\n", L::name);
            same = false;
        }
    });
    return same;
}

}  // namespace

int main(int argc, char** argv) {
    bench::init(argc, argv);

    const auto peers = make_peers(256);
    // A valid-looking peers array cut into malformed: the parser scans the whole
    // payload before rejecting it, so this measures reject throughput.
    std::string peers_bad = peers_to_json(peers);
    peers_bad.back()      = ',';

    const std::vector<Dataset> data = {
        {"config", "small nested object", make_config_json()},
        {"peers", "256 peer records", peers_to_json(peers)},
        {"numbers", "2000 float pairs", make_numbers_json(2000)},
        {"strings", "1000 escaped strings", make_strings_json(1000)},
        {"integers", "10000 int64", make_integers_json(10000)},
        {"longstr", "500 x 256 B, no escapes", make_long_strings_json(500, 256)},
        {"bigobj", "1000-key object", make_large_object_json(1000)},
        {"longkeys", "1000 x 40 B keys", make_long_key_object_json(1000, 40)},
        {"sink", "2000 mixed records", make_kitchen_sink_json(2000)},
        {"deep", "256-level nesting", make_deep_json(256)},
        {"complex", "3.8 MB, everything at once", make_complex_json()},
    };
    auto dataset = [&](const char* key) -> const Dataset& {
        for (const Dataset& d : data)
            if (std::string(d.key) == key) return d;
        std::abort();
    };

    if (!bench::listing() && !check_complex(dataset("complex").src)) return 1;

    bench::banner("degitx::json (librats) vs reference DOM libraries and librats::Json (stable)",
                  "reference libraries:" + references());
    bench::Bench b;
    b.config().min_time = 0.5;
    b.config().rounds   = 9;

    auto title = [](const char* op, const Dataset& d) {
        return std::string(op) + " · " + d.key + " (" + d.what + ")";
    };

    // ── Parse ────────────────────────────────────────────────────────────────
    for (const Dataset& d : data) {
        b.group(title("Parse", d), std::string("parse/") + d.key).bytes(double(d.src.size()));
        each_lib([&](auto lib) {
            using L = decltype(lib);
            b.run(L::name, [&] { auto j = L::parse(d.src); do_not_optimize(j); });
        });
    }

    // ── One typed message, as MessageJson handles it ─────────────────────────
    // Receive: parse the payload, hand it over, drop it (librats parses into a 4 KiB stack
    // arena, as MessageJson::on_typed does). Send: build {"text": ..., "n": ...} and write it.
    const std::string chat = R"({"text":"hello there, how are you?","n":7})";
    for (const auto& [key, src] : {std::pair<const char*, const std::string*>{"chat", &chat},
                                   {"config", &dataset("config").src}}) {
        b.group(std::string("Receive a message · ") + key, std::string("receive/") + key)
            .bytes(double(src->size()));
        each_lib([&](auto lib) { run_receive<decltype(lib)>(b, *src); });
    }
    const std::string chat_text = "hello there, how are you?";
    b.group("Send a message · build and write {text, n}", "send/chat");
    each_lib([&](auto lib) { run_send<decltype(lib)>(b, chat_text); });

    // ── Serialize, compact and pretty ────────────────────────────────────────
    for (const char* key : {"peers", "integers", "longstr", "sink", "complex"}) {
        const Dataset& d = dataset(key);
        b.group(title("Serialize", d), std::string("serialize/") + key).bytes(double(d.src.size()));
        each_lib([&](auto lib) {
            using L      = decltype(lib);
            const auto j = L::parse(d.src);
            b.run(L::name, [&] { L::dump(j); });
        });
    }
    for (const char* key : {"peers", "sink", "complex"}) {
        const Dataset& d = dataset(key);
        b.group(title("Serialize pretty", d), std::string("serialize_pretty/") + key);
        each_lib([&](auto lib) {
            using L      = decltype(lib);
            const auto j = L::parse(d.src);
            b.run(L::name, [&] { L::pretty(j); });
        });
    }

    // ── Build a DOM in code ──────────────────────────────────────────────────
    std::vector<std::string> keys;
    for (int i = 0; i < 1000; ++i) keys.push_back("key_" + std::to_string(i));

    b.group("Build · 256 peer objects", "build/peers").items(double(peers.size()));
    each_lib([&](auto lib) {
        using L = decltype(lib);
        b.run(L::name, [&] { auto j = L::build_peers(peers); do_not_optimize(j); });
    });
    b.group("Build · 1000-key object", "build/bigobj").items(double(keys.size()));
    each_lib([&](auto lib) {
        using L = decltype(lib);
        b.run(L::name, [&] { auto j = L::build_object(keys); do_not_optimize(j); });
    });

    // ── Read a DOM ───────────────────────────────────────────────────────────
    b.group("Field access · sum over 256 peers", "access/peers").items(double(peers.size()));
    each_lib([&](auto lib) {
        using L = decltype(lib);
        auto j  = L::parse(dataset("peers").src);
        b.run(L::name, [&] { auto s = L::sum_peers(j); do_not_optimize(s); });
    });
    b.group("Keyed lookup · 1000 hits in a 1000-key object", "lookup/bigobj").items(double(keys.size()));
    each_lib([&](auto lib) {
        using L      = decltype(lib);
        const auto j = L::parse(dataset("bigobj").src);
        b.run(L::name, [&] { auto s = L::lookup(j, keys); do_not_optimize(s); });
    });
    b.group("Walk + typed extract · complex", "walk/complex");
    each_lib([&](auto lib) {
        using L      = decltype(lib);
        const auto j = L::parse(dataset("complex").src);
        b.run(L::name, [&] {
            Acc a;
            L::walk(j, a);
            do_not_optimize(a.ints);
            do_not_optimize(a.floats);
        });
    });

    // ── Robustness and the whole trip ────────────────────────────────────────
    b.group("Reject · malformed peers, non-throwing", "reject/peers").bytes(double(peers_bad.size()));
    each_lib([&](auto lib) {
        using L = decltype(lib);
        b.run(L::name, [&] { auto r = L::reject(peers_bad); do_not_optimize(r); });
    });
    const std::string& complex = dataset("complex").src;
    b.group("Round trip · parse, dump, parse · complex", "roundtrip/complex").bytes(double(complex.size()));
    each_lib([&](auto lib) {
        using L = decltype(lib);
        b.run(L::name, [&] {
            const auto j  = L::parse(complex);
            auto       j2 = L::parse(L::text(j));
            do_not_optimize(j2);
        });
    });
    return 0;
}
