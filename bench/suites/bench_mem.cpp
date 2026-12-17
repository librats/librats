// ─────────────────────────────────────────────────────────────────────────────
//  bench_mem.cpp — what a parsed DOM holds: degitx::json (what librats uses)
//  against librats::Json, which it replaced, and the reference libraries.
//
//  Two counters per parsed DOM:
//    resident  net heap still held while the DOM is alive (the input string is
//              allocated before the window, so it is not counted);
//    allocs    how many allocations building it took — the real driver behind
//              the per-node-new vs arena gap.
//
//  Counting goes through framework/alloc_track (global operator new/delete,
//  block sizes from the allocator itself), so a block is charged what the
//  allocator really gave it. That instrumentation costs a little per allocation,
//  which is why this is a binary of its own: bench_json's timings stay clean.
//  The time shown here is the same parse under that instrumentation.
// ─────────────────────────────────────────────────────────────────────────────

#include "framework/alloc_track.h"
#include "framework/bench.h"
#include "support/json_data.h"
#include "support/json_libs.h"

#include <memory_resource>
#include <string>
#include <vector>

using bench::do_not_optimize;
using namespace benchdata;
using namespace jsonlibs;

int main(int argc, char** argv) {
    bench::init(argc, argv);
    // degitx::json allocates through std::pmr; count that heap like every other library's.
    std::pmr::set_default_resource(track::counted_resource());

    struct Dataset {
        const char* key;
        std::string src;
    };
    const std::vector<Dataset> data = {
        {"peers", peers_to_json(make_peers(256))},
        {"numbers", make_numbers_json(2000)},
        {"strings", make_strings_json(1000)},
        {"integers", make_integers_json(10000)},
        {"longstr", make_long_strings_json(500, 256)},
        {"bigobj", make_large_object_json(1000)},
        {"longkeys", make_long_key_object_json(1000, 40)},
        {"sink", make_kitchen_sink_json(2000)},
        {"complex", make_complex_json()},
    };

    bench::banner("JSON DOM memory — heap a parsed DOM holds, and the allocations it took",
                  "sizeof(degitx::json::Value) = " + std::to_string(sizeof(degitx::json::Value)) +
                      " B, sizeof(librats::Json) = " + std::to_string(sizeof(librats_stable::Json)) +
                      " B; RapidJSON reserves its arena in 64 KiB chunks; reference libraries:" +
                      references());
    bench::Bench b;
    b.config().min_time = 0.2;
    b.config().rounds   = 5;
    b.config().rank     = false;  // the time is incidental here; the counters are the point

    for (const Dataset& d : data) {
        b.group(std::string("DOM · ") + d.key + " (input " + bench::fmt_bytes(double(d.src.size())) + ")",
                std::string("dom/") + d.key);
        each_lib([&](auto lib) {
            using L           = decltype(lib);
            bench::Result& r = b.run(L::name, [&] { auto j = L::parse(d.src); do_not_optimize(j); });
            if (!r.active()) return;
            const track::Stats before = track::snapshot();
            const auto         j      = L::parse(d.src);
            const track::Stats after  = track::snapshot();
            do_not_optimize(j);
            r.counter("resident", double(after.live - before.live), bench::Unit::Bytes)
                .counter("allocs", double(after.allocs - before.allocs))
                .counter("x_input", double(after.live - before.live) / double(d.src.size()));
        });
    }
    return 0;
}
