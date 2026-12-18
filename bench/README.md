# bench — librats' benchmark suite

Every benchmark here answers the same shape of question: **is the current
implementation actually better than what it replaced (or than the library we are
measuring ourselves against), and by how much?** So each suite links its own
subject *and* a reference side into one binary and prints them side by side.

## Layout

```
bench/
├── framework/        the harness — project-agnostic, no librats in it
│   ├── bench.h           timing loop, calibration, comparison report
│   └── alloc_track.*     global operator new/delete counters
├── support/          scaffolding a suite needs to exercise librats
│   ├── net_mock.h       mocked kernel socket buffers (exact syscall counts)
│   ├── json_data.h      dataset generators
│   └── json_libs.h      one adapter per JSON library, shared by bench_json and bench_mem
├── baseline/         frozen copies of what we are measured against
│   ├── stable_json.*        librats::Json, which degitx::json replaced in 1.6
│   ├── stable_bencode.*     librats' BencodeValue, which degitx::bencode replaced in 1.8
│   ├── stable_krpc.*        KRPC encode/decode over it, as shipped before 1.8
│   └── legacy_buffers.*     receive/send buffers, pre-5d64343
├── suites/           the benchmarks themselves — one file, one executable
│   ├── bench_json.cpp    degitx::json vs nlohmann vs RapidJSON vs librats::Json
│   ├── bench_mem.cpp     heap a parsed DOM holds, and the allocations it took
│   ├── bench_bencode.cpp KRPC and metainfo: degitx::bencode vs BencodeValue
│   ├── bench_rx.cpp      receive path, current vs pre-5d64343
│   ├── bench_tx.cpp      send path, current vs pre-5d64343
│   ├── bench_poller.cpp  readiness notifications: how many, and what each costs
│   ├── bench_dht.cpp     keyspace primitives vs libtorrent's
│   ├── bench_crypto.cpp  Noise primitives vs the noise-c reference
│   ├── bench_transport.cpp  TCP vs the reliable-UDP stream, two live Nodes
│   │                        (loopback, or between two hosts over a real path)
│   ├── bench_path.cpp    the datagram transport against a modelled path —
│   │                     delay, drop-tail queue and loss, in virtual time
│   └── bench_node.cpp    a node doing nothing: threads, wakeups, CPU, start/stop
├── run.py            run every suite, keep the JSON (one directory per run)
├── compare.py        compare two such directories, with the rounds' spread
└── CMakeLists.txt
```

The four top-level directories are four different *kinds* of code, and keeping
them apart is the point:

* **`framework/`** knows nothing about librats and never will. It is the thing you
  could copy into another project.
* **`support/`** is librats-specific, but it is not under test — it is the rig the
  subject is mounted in (a fake socket, a data generator).
* **`baseline/`** is code that already shipped, frozen in its own namespace
  (`librats_stable`, `librats_legacy`) so old and new can link into one binary.
  **Never "fix" anything in here** — the whole point is that it behaves exactly
  like the code it is standing in for. Regenerate it from git, don't edit it.
* **`suites/`** is where a benchmark actually lives, and it should read as the
  experiment: what is compared, under what workload, measured how.

Everything includes from the `bench/` root, so an include path says which layer it
belongs to: `#include "framework/bench.h"`, `"support/net_mock.h"`,
`"baseline/stable_json.h"`.

## Build & run

```bash
cmake -S bench -B bench/build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build bench/build
./bench/build/bin/bench_rx        # …or bench_tx, bench_json, bench_dht, …
./bench/build/bin/bench_transport # two live Nodes on loopback; takes ~1 min
./bench/build/bin/bench_transport --serve            # …or the same suite between
./bench/build/bin/bench_transport --connect HOST:PORT #   two hosts, over a real path
                                                     # (--no-offload: UDP without GSO/GRO, USO/URO)
./bench/build/bin/bench_path      # congestion control against a modelled path; --cc=bbr|reno
```

Every binary also takes Google Benchmark's flags, so tools built for that format
can drive it (`ana gbench run bench/build/bin`, for one):

```bash
./bench/build/bin/bench_json --benchmark_list_tests=true          # the names, nothing else
./bench/build/bin/bench_json --benchmark_filter='parse<librats>'  # regex over the names
./bench/build/bin/bench_json --benchmark_out=json.json --benchmark_out_format=json \
                             --benchmark_repetitions=10 --benchmark_min_time=0.05s
```

`--benchmark_repetitions` is the number of measured rounds, `--benchmark_min_time`
the time target of one round (`<n>x` fixes the iterations instead), and
`--benchmark_color=false` turns colour off. Other `--benchmark_*` flags are
accepted and ignored; everything else is the suite's own (`bench_path --help`,
`bench_transport --help`).

Benchmarks are always compiled `-O3 -DNDEBUG`, whatever the parent tree is
configured as, and librats sources are compiled *into* each binary rather than
linked from the main build — so the code under test is optimized identically to
whatever it is being compared against.

`-DBENCH_FETCH_REFS=OFF` configures without a network. Three suites want a
third-party reference, all fetched at configure time and all optional: the JSON
suites take nlohmann/RapidJSON (whichever the build finds becomes an extra column)
and `bench_crypto` takes noise-c (without it that suite is skipped, with a warning
naming `-DBENCH_NOISEC_DIR=/path/to/noise-c` if you already have a checkout).
Everything else has no third-party dependency and builds straight from a compiler
if you prefer:

```bash
g++ -std=c++20 -O3 -DNDEBUG -Isrc -Ibench \
    bench/suites/bench_rx.cpp bench/baseline/legacy_buffers.cpp \
    bench/framework/alloc_track.cpp \
    src/librats/core/receive_buffer.cpp src/librats/wire/frame.cpp -o bench_rx   # + -lws2_32 on Windows
```

## The harness — `framework/bench.h`

Header-only, no dependencies, nothing librats-specific.

```cpp
#include "framework/bench.h"

int main(int argc, char** argv) {
    bench::init(argc, argv);                     // the --benchmark_* flags
    bench::banner("Hashing", "what is compared, in one line");
    bench::Bench b;

    b.group("Hash · 1 KiB", "hash/1k").bytes(1024);   // console title, machine key
    b.run("std",  [&] { /* ... */ });            // hash<std>/1k
    b.run("mine", [&] { /* ... */ });            // hash<mine>/1k
}                                                // report printed on destruction
```

* **Timing** — each benchmark is calibrated to a per-round time target, warmed up,
  then timed over several rounds. The console shows the median and, when the rounds
  disagree by 8 % or more, their spread (`±%`); the JSON carries every round.
  `bench::do_not_optimize()` / `bench::clobber()` keep the work from being deleted.
* **Comparison** — within a group every entry is ranked against the fastest
  (`vs best`). `b.config().rank = false` turns that off where time is not the point.
* **Names** — every benchmark has a stable machine name, `family<variant>/case`.
  The group's key gives the family and the case; the run's label, slugged, or an
  explicit `b.run(label, variant, fn)` fills the angle brackets. Rows that are sizes
  or states of one thing rather than competitors use `b.run_case(label, key, fn)`:
  `family/case/key`. A duplicate name stops the program. Names are what results are
  matched by between builds, so renaming one starts its history over.
* **Counters** — `b.run(...).counter("allocs", n)` puts an exact figure next to the
  time: an extra console column and an extra field in the run's JSON records.
  `bench::Unit::Bytes` shows it as bytes.
* **Suites with their own tables** — `bench::claim(name)` registers a name (and
  answers whether to measure it), `bench::submit(result)` hands a finished record
  to the JSON, `bench::listing()` says the binary is only listing names.
  `bench_path` works this way.

Tuning: `b.config().min_time = 0.5; b.config().rounds = 9;` (the flags override both).

## The JSON suites

`bench_json` measures the JSON librats uses — libdegitx's `degitx::json` since
step 1.6, the variant named `librats` — against `nlohmann::json`, RapidJSON, and
`librats::Json`, the library's own implementation until then (`baseline/stable_json`,
the variant named `stable`): parse, serialize (compact and
pretty), building a DOM in code, field access, keyed lookup, rejecting malformed
input, a walk over every value, and a parse → dump → parse round trip. Names are
`<operation><library>/<dataset>`, e.g. `parse<librats>/peers`. Datasets live in
`support/json_data.h` and cover librats' real traffic (peers, config, float/string
blobs), general shapes (integer arrays, long escape-free strings, wide objects,
deep nesting), and `complex`: one 3.8 MB document with all of it at once. Before
timing anything the suite checks that librats round-trips `complex` and that every
library reads the same values from it, and exits with an error if not.

`bench_mem` reports, per parsed DOM, the heap it holds (`resident`, and as a
multiple of the input, `x_input`) and the allocations it took (`allocs`). Counting
goes through `framework/alloc_track`, which overrides the global `operator new`;
that costs a little per allocation, so it is a binary of its own and
`bench_json`'s timings stay clean. RapidJSON is given an allocator that forwards to
`operator new` (in both suites), so its arena is counted like everyone else's heap.

## The bencode suite — `bench_bencode`

`bench_bencode` measures bencode where librats spends it: the DHT's KRPC messages
and BitTorrent metainfo. The variant `librats` is the code since step 1.8
(`KrpcProtocol` over libdegitx's `degitx::bencode`); `stable` is what it replaced,
the `BencodeValue` tree (`baseline/stable_bencode`) and the KRPC codec written over
it (`baseline/stable_krpc`), both frozen as they shipped. KRPC is compared end to
end — a datagram decoded into a `KrpcMessage`, a truncated one refused, a message
encoded — for a `get_peers` query and a reply with a token, 8 contacts and 8 peers.
The metainfo case (1000 files) decodes a .torrent and walks what `TorrentInfo`
reads, at the bencode layer since the old `TorrentInfo` is not kept;
`torrent_parse<librats>` times `TorrentInfo::from_bytes` itself, with nothing to
compare against. Before timing, the suite checks that both encoders write the
same bytes and both decoders read the same message back, and exits if not. It
links the library, so it is built with the `BENCH_TRANSPORT` suites.

## The I/O suites — `bench_rx`, `bench_tx`

These measure the connection's receive and send paths against the implementation
they replaced in commit `5d64343` ("optimized receive_buffer + chained_send_buffer").

**What is actually under test.** Not the buffers in isolation — a buffer is only as
good as the loop driving it. Each suite reproduces the *real* read/write loops of
both commits (`Connection::on_readable`/`flush`, `PeerConnection::do_read`/`flush`)
verbatim, so what gets compared is the whole path.

Three things are instrumented:

* **syscalls** — the socket is mocked (`support/net_mock.h`), so `recv()` / `send()`
  / `sendmsg()` call counts and the number of iovec entries handed to the kernel are
  exact and repeatable. `RxKernel` hands back `min(len, queued)` and returns
  `EWOULDBLOCK` when dry, so a short read means what it means on a real socket;
  `TxKernel` accepts at most `per_call` bytes (≈`SO_SNDBUF`) and at most `budget`
  bytes before blocking (a congested peer).
* **memory** — `framework/alloc_track.cpp` overrides the global `operator
  new`/`delete` and counts allocations, total churn and peak residency. The block
  size on free comes from the allocator (`_msize` / `malloc_usable_size`), *not* from
  a prepended header, so no allocation changes size class because of the
  instrumentation.
* **time** — measured with the syscall mocked down to a memcpy: the naked cost of
  the buffer machinery. A real `recv()`/`send()` costs around 1 µs, so read the time
  next to the call count: a buffer that does more userland work in order to make
  fewer syscalls wins only once those are added back.

The counters, per row: `recv` / `send` calls, `iov` (buffers handed to the kernel in
total; the old send queue could only show it the front chunk), `allocs`, `churn`
(every byte the allocator handed out), `peak_cap` / `end_cap` (what the receive
buffer peaked at and still holds once the wire goes quiet), `peak_q` (the send
queue's own `allocated()` at its high-water, which is what the 8 MiB high-water mark
reads) and `hidden` (heap the send queue sat on beyond what `allocated()` admitted —
memory a peer that stops reading could make us carry past that mark unseen; it must
stay near zero).

`bench_rx` ends with two **decay** rows: a peer that sends one big message and
falls silent, and one that declares a 4 MiB block, sends 16 KiB and stalls. Both
report the capacity while busy and after eight idle sweeps (`busy_cap`, `idle_cap`);
the old buffer has no sweep and keeps its high-water mark for good.

`bench_tx` carries a third variant, **`cork`**: queue a batch of messages and
flush *once*, the way libtorrent's `cork` does. It is **not** in the library — every
`send_*()` flushes immediately — and the column exists to show what the gather
machinery is still leaving on the table.

## The poller suite — `bench_poller`

`bench_rx` and `bench_tx` measure what happens *after* the poller says a socket is
ready. This one measures the saying: how many times `src/librats/core/io_poller.cpp` has to
wake the reactor to deliver one application message, and what each of those wakeups
costs as the registered set grows. Nothing is mocked — real loopback sockets, the
real poller, driven exactly the way `Reactor::run()` drives it (one blocking
`wait()`, read the socket dry, then keep asking with a zero timeout). A readiness
notification is not something you can mock and still be measuring it.

| benchmarks | what it isolates |
|---|---|
| `round_trip<tcp\|udp>` | one message round trip, with `reports`: readiness notifications spent per message. **1.00 is the floor** |
| `icmp_recovery<before\|after>` | the same datagram socket before and after an unreachable destination |
| `scale/sockets:N`, `scale/listener` | cost per event with N sockets registered, and what a listen socket adds |

The `reports` counter is a ratio, not a duration, and it is the one to read first.
Every backend can deliver a message in one notification, but a completion-port
design has to work for it: arming the next overlapped receive while the data that
triggered the last one is still unread makes that receive complete on the spot, and
the caller comes back to an empty socket. That was the measured state of this code
— exactly **2.00** reports per message, half of them finding nothing — and it
doubled wakeups *and* reads across the whole receive path.

The two `icmp_recovery` rows must stay **equal**. On Windows an ICMP Port Unreachable
for an earlier send is delivered to the next receive as an error. The
overlapped-receive backend that came before AFD polling failed its next arm on
that error and moved the socket to a WSAPoll fallback — correct, but 1.4x slower
per datagram, and nothing ever moved it back. The AFD backend has no fallback to
fall into; a gap between those rows would mean one transient ICMP packet slows the
busiest socket in the process for the rest of its life.

`scale` should be flat, listener included. Before AFD polling the
listener row read **1.44x**: a listen socket cannot carry
overlapped I/O, so it lived in a second mechanism polled on every `wait()`, and
every server node paid that on every iteration of its reactor loop. An AFD poll
covers a listen socket like any other, and the row now reads 1.00x.

Loopback delivery is immediate, so these figures isolate the poller's own cost and
nothing else. A real network adds latency to the wait, not to the work measured
here — which is exactly why a wasted wakeup shows up so clearly.

## The DHT suite — `bench_dht`

librats' keyspace primitives (`src/librats/dht/id.h`) against the equivalent libtorrent
algorithms. Real libtorrent can't be linked here (`reference/` drags in Boost.Asio
and the whole session machinery), so the reference side is a standalone re-port of
`reference/kademlia/node_id.cpp` + `sha1_hash.hpp`, kept in libtorrent's *native*
representation (a 160-bit id as 5×uint32) so the comparison isn't rigged. The
sorted-insert groups (`sorted_insert/m:16`, `m:128`, `m:1024`) set librats' two
linear passes against libtorrent's binary search and a merged single pass, with the
comparator held constant.

## The path suite — `bench_path`

`bench_transport` measures the two wires over paths that are far too good to
exercise the half of the datagram transport that exists for bad ones. Loopback
has no delay, no queue and no loss; a LAN has a round trip of tens of
microseconds. On both, slow start reaches its ceiling inside the first
millisecond, the pacer's budget exceeds a whole window, nothing is retransmitted
and the congestion window is never reduced — so every figure they produce is a
floor on *cost* and says nothing about *behaviour*.

`tools/badnet.sh` covers part of the rest by putting netem in the way, and it is
the right tool for "does this still work when the network is hostile". It is the
wrong tool for "did this change make it worse": netem is random, two runs of the
same binary differ by more than most regressions do, and a verdict needs many
runs to resolve even a large effect.

So this suite uses no network at all. `UdpStream` never reads the clock itself —
every entry point takes `now` — which makes the congestion controller a pure
function of its inputs and lets it run in virtual time against a model of the
thing that actually pushes back: a drop-tail queue, a serialiser at the link
rate, and a propagation delay. `--cc=bbr` (the default) or `--cc=reno` picks the
controller every row runs, except `compete`, whose rows name their own:

| | what it answers |
|---|---|
| `bulk` | utilisation on paths of different rate, delay and buffer depth — plus the retransmissions and window reductions that say *how* it got there. A low utilisation with **few** reductions is a sender that never found the path; a low one with **many** is a sender that keeps losing it, and the two want opposite fixes. The `overtaken` rows lose nothing but hold a share of the datagrams 8 ms back, overtaken by those behind: what a sender that takes reordering for loss pays. The `loss+ovt` rows add 1% overtaken to the loss row above them: once a path has reordered, a loss is found by time alone rather than by three packets past it, and these say what that later detection costs where both happen. |
| `idle` | what the congestion window is worth after nobody has validated it for ten seconds, and what the burst that follows costs. The shape of most peer-to-peer traffic: silence, a burst, silence. |
| `loss` | one path with loss taken from 0 % to 30 % in both directions: where the throughput curve turns into a cliff, and whether the connection survives it at all. Reno's curve is the well-known 1/sqrt(p); BBR's is the reason it is the default. |
| `delay` | the standing queue a bulk transfer keeps at the bottleneck — what every other message to that peer, or through that router, waits behind. |
| `compete` | two flows through one bottleneck, the second joining late: each one's share and Jain's fairness index, for BBR and Reno against themselves and each other. |
| `memory` | what one connected pair actually holds, through the allocator rather than resident-set size. `bench_transport` reports resident bytes per *node*, part of which is the mux's batch buffers (allocated once, resident only as far as traffic fills them); this is the part that scales with peers. |
| `tail` | request/response, where the packet that goes missing is the last one and has nothing behind it to reveal the loss. A latency distribution, because the median is untouched by definition and the whole effect is in the tail. |
| `realtime` | live video over one stream — 30 fps, a keyframe five times the size of the rest every two seconds — reported as frame latency over the path's one-way delay, the share of frames *late* (more than 100 ms after the path allowed, which is dropped or frozen in a call), freezes by WebRTC's rule (longest, and total), and *recover*: how long after an event ends until a full second of frames is on time again. Fixed-rate rows show what the reliable, in-order stream does to video under random loss, loss in 20 ms bursts and 100 ms fades, a long path, competing bulk on the path or on the same stream, video coming back the other way, a capacity drop, a capacity swinging every 2 s, and outages of 0.3–3 s; `adaptive` rows retarget the encoder from `PathStats` every 100 ms, which is what an application can do with that API alone. A second table runs the same source shaped differently — keyframes ten times the rest, intra refresh with none, noisy frames with scene cuts, a rate control that answers over a second, three temporal layers — against a clean path, 1% loss, a 0.5 BDP buffer and the adaptive source with and without the capacity drop: the codec itself is invisible to the path, how its encoder spreads the rate over frames is not. A third table runs classes of video — a 720p30 call, 1080p30, a 1080p60 game stream, 4K60, an 8K60/near-lossless source, a screen share — over kinds of path: mobile (15 Mbit/s, bursty loss), Wi-Fi (50 Mbit/s, a fifth of the datagrams held back 8 ms, holding back those behind them as a block-ack window does), home (100), fiber (500), LAN (1 Gbit/s) and far (100 Mbit/s, 200 ms); it reports the share of frames late and how long a keyframe takes to land, and leaves out a source above 90% of its link. A frame past `SendOptions::kMaxLivePayload` is refused, as the API refuses it. A last one overtakes a share of the datagrams by 8 ms on a 50 Mbit/s path, or delays every datagram by its own draw from 0–10 ms (a path that keeps no order: per-packet jitter, a bonded link): what reordering costs each class, with and without 0.5% of the datagrams lost as well, so repairs and FEC have real work — read twice: the frames late, and the share of packets sent again. `--realtime` runs only these sections. |
| `peers` | one sender, the same video to each of several peers — a call of many, a stream served from home: a connection to each, each with its own controller, all through the sender's 20 Mbit/s uplink. The share of frames late over every peer and for the one worst off, the longest freeze, the video produced together and how evenly (Jain), and the repair symbols. Fixed 2.5 Mbit/s sources to 2–7 peers, adaptive ones and ones sized to their own estimate, which cannot all fit and must share; peers joining a few seconds apart, whose Startup lands in a queue the others keep; loss, jitter and a bulk flow on the path. |
| `deep` | bufferbloat: video through a 20 Mbit/s bottleneck with half a second of buffer, the depth of many a home router's, where a burst that overshoots is queued rather than dropped — in front of every frame after it. Sources sized to the estimate, fixed and adaptive, on a clean path, with a radio's jitter, and beside a bulk flow that fills the buffer. Where a sender that pads to verify a queue (BBR, "Flows that do not fill the pipe") must not feed on its own queue, and where a round trip lifted past a frame's lifetime must come back down. |

Each row is also a benchmark record, `<table><controller>/<row>` (a row indented
under another is named under it: `realtime<bbr>/4_of_10_mbit_40_ms/1_in_20_ms_bursts`),
with the row's cells as counters named after the columns and each seed as one
repetition; its time is how long the row took to compute. Over the same toolchain
the counters are exact, which makes them the figures to track between builds.
`--benchmark_filter` selects which records are written; every row still runs.

`--seeds=N` (or `--seeds=A-B`) runs every row over that many seeds side by
side, one thread each: every cell is then their mean, and a dim line under the
row gives the least and the most. A seed is one draw of everything random in a
run — the path's losses and delays, the source's noise, and, salted into the
connection ids, the controller's own draws (BBR's probe phases), so even a row
without loss is a sample of where a probe lands. Without the flag each row is
the one reference run, the same as every build before it. Sixteen seeds of the
whole suite take about a minute on sixteen cores.

The memory rows deserve a word on method. Counting goes through the global
`operator new` hook (`framework/alloc_track.h`) rather than RSS, because RSS
moves in page-sized steps, carries allocator slack, and does not come back when a
buffer is freed — none of which is true of a per-stream figure you want to
multiply by a thousand peers. The suite's own scratch buffers are allocated
outside the measured region for the same reason: a benchmark that charges itself
to the subject is measuring the wrong thing.

A run takes some fifteen seconds with one seed and is deterministic by construction: same build,
same numbers, every time. That is the point — it makes small regressions visible,
which no real path does. The cost of that is the usual one for a model: no
ack compression, and reordering, competing traffic and variable delay only in
the rows that say so. These
are not predictions about a real network. They are a comparison between builds,
and are only useful read that way.

## The transport suite — `bench_transport`

The odd one out here, deliberately. Every other suite measures a **component**
against the implementation it replaced; this one measures a **path**: the same
encrypted protocol carried by the kernel's TCP stack and by the library's own
reliability layer over datagrams (`src/librats/transport/udp_stream.*`, `udp_mux.*`).
Nothing is mocked — two real `librats::Node`s in one process, real loopback
sockets, a real Noise_XX handshake, one reactor thread each.

Because the subject is the whole path, this is also the only target that **links
librats built as a subproject** instead of compiling a hand-listed set of sources
(`add_subdirectory` with tests/client/examples/bindings/install forced off). The
"optimized identically" rule still holds: `add_compile_options(-O3 -DNDEBUG)` is
issued before the subdirectory is added, so the library is built with the suite's
flags whatever the parent tree is configured as. `-DBENCH_TRANSPORT=OFF` skips it
if you only want the micro-suites.

In loopback mode it also writes records, so a change to the transport, the reactor
or the dialer can be compared with the build before it: `dial`, `rtt`, `bulk`,
`small`, `idle`, `burst` (each `<tcp>` and `<udp>`) and `fallback/cold|warm`.
Every record's time is lower-is-better (bulk is ns per MiB, small ns per message,
idle CPU ns per second); the figures the console shows the other way round
(MB/s, msg/s) are counters beside it. Live sockets are noisy, so one run is not a
verdict: `--benchmark_repetitions=N` runs the whole suite N times, and
`compare.py` looks at the spread of those rounds before calling anything a
regression.

The question it answers is not "is our UDP faster than TCP" — on loopback that
comparison is rigged, because a user-space stack skips no kernel work there. It
is **what moving reliability into user space costs, and where the two wires stop
being interchangeable**. `Link` (`src/librats/transport/link.h`) promises a peer over
either wire is indistinguishable to every layer above; these experiments are
picked to find where that promise is thin.

| experiment | what it isolates |
|---|---|
| `dial`     | round trips before the first application byte: TCP connect + Noise_XX vs Syn/Ack + Noise_XX |
| `rtt`      | serial request/response — the shape most likely to put `UdpStream::kDelayedAck` (20 ms) on the critical path |
| `bulk`     | steady-state throughput and, more usefully, **CPU-seconds per gigabyte** |
| `small`    | per-message rather than per-byte costs |
| `idle`     | N connected peers doing nothing — the price of `UdpMux::kTickInterval` sweeping every stream every 20 ms, plus resident bytes per peer |
| `burst`    | the largest *unpaced* application burst each wire survives before `CloseReason::SlowConsumer` |
| `fallback` | what the Happy-Eyeballs race in `node/dialer.h` costs against a TCP-only peer, cold and on a re-dial |

Three of these exist mainly because they can fail:

* **`burst`** — on TCP the burst lands in the kernel's send buffer; on the
  datagram side there is no such buffer, so the stream's send queue (twice the
  congestion window, 2 MiB at least) is all that absorbs it and the rest piles into the connection's queue until it
  crosses `Connection::kDefaultSendHighWater` (8 MiB). Identical application code
  can therefore survive on one wire and lose its peer on the other, with no
  writable/backpressure callback through which it could have known. The row
  reports where that line sits.
* **`small`** — the large gap this shows is *not* the datagram stack being fast,
  and it is *not* Nagle either. Setting `TCP_NODELAY` makes this row **3.2x
  worse**, measured; the kernel's segment counter shows Nagle is currently the
  only thing coalescing small frames (200 k messages in 14'284 segments with it
  on, 264'340 with it off), and `strace` counts one `sendmsg` per frame in both
  builds. The real cost is that `Connection::send()` flushes write-through, so
  every frame makes its own trip into the kernel on either wire — the datagram
  side only partly escapes it, by topping up the tail packet in
  `UdpStream::write()`, batching datagrams per syscall and, where the kernel
  has segmentation offload, sending a run of them as one buffer (`--no-offload`
  turns that off for comparison).
  Deferring the flush to the end of a reactor turn brings the two wires to
  ~1.1–1.3x of each other. Read it together with `rtt`, which has one frame in
  flight and so can show none of this.
* **`fallback`** — `identify` already tells a node which transports a peer
  accepts. A re-dial that costs the same as a cold one means that knowledge never
  reaches the dial.

**Reading the numbers.** CPU is whole-process: both nodes live in the benchmark,
so a figure covers sender *and* receiver — the honest number for a P2P node,
which is usually both. Loopback has no loss, no reordering and a near-zero RTT,
so congestion control, retransmission and the selective-ack path are all measured
at their cheapest: **every UDP figure is a floor on cost, not a ceiling.**

### The same suite over a real path

Loopback is the only way to get a controlled A/B of two transports, and it is
also the one path on which most of what the datagram stack exists for is
invisible: no propagation delay for an ack to hide behind, no MTU, no loss for
the SACK path to repair, no reordering, no middlebox. Slow start never ends and
the RTO never fires.

So the same binary is also the remote end of itself. Run it on the far host and
measure from the near one:

```bash
# on the remote host — stays up, prints the port to dial
./bench/build/bin/bench_transport --serve [--port 9977] [--transport tcp|udp|both]

# on this host — measures, prints the same tables, exits
./bench/build/bin/bench_transport --connect HOST:PORT [--bulk-mb 64] [--rtt 500]
```

Both ends must pass the same `--protocol` (it is bound into the Noise handshake,
so a mismatch cannot complete one at all), and the responder must be reachable on
that port over every wire being measured — a wire that never comes up is reported
as such and the table drops to one column instead of comparing against zeros.
`--help` lists the sizing flags (`--frame-kb`, `--credit-kb`, `--small`,
`--small-credit`, `--rtt-bytes`, `--dials`, `--bind`).

| experiment | what changes when the path is real |
|---|---|
| `dial`     | counts **round trips**, not node setup. The note under `bench_dial()` stops being theoretical here: folding the initiator's first Noise message into the Syn is worth one whole RTT of every dial |
| `rtt`      | `min` is the path, `median − min` is what this stack adds, and `p99` is queueing — a p99 ~20 ms above the median is `UdpStream::kDelayedAck` on the critical path |
| `bulk`     | **both directions**, because real links are asymmetric: upload (we send) and download (the remote pushes on request), each with its own CPU-per-GB |
| `small`    | per-message cost where a per-packet round trip is not free |

Both ends run the same four channels: `echo` (returned verbatim), `data`, `ack`
(cumulative `[u64 bytes][u64 msgs]` from whoever is receiving `data`), and `ctl`
(`flush`, `push <bytes> <frame> <credit>`). The acks do two jobs at once — they
pace the sender, so neither wire is ever measured while it is being dropped as a
slow consumer (see `burst` above), and they are how the sender knows the bytes
*landed* rather than merely left. Channels share one ordered stream, so a `flush`
sent after the last data frame is delivered after it and the closing ack is exact.

Two things to keep in mind reading a remote run. CPU is still whole-process, but
here a process is **one** node, so the per-gigabyte figures are per-node and the
upload (sender) and download (receiver) rows are directly comparable. And on a
very fast path both wires carry an extra artifact: the ack stream is small
messages, and every frame currently costs its own write (see `small` above), so
a narrow credit window paces the sender late — `--credit-kb` is the runway that
absorbs it, and on any link whose bandwidth-delay product fits inside the credit
window it does not arise.

Loss behaviour on a *synthetic* lossy path (`netem`) is still out of scope; this
mode measures whatever loss the real path actually has.

## The crypto suite — `bench_crypto`

librats' crypto — libdegitx's since step 1.3 of the migration — against the
**noise-c** code librats carried before (fetched at configure time, or
`-DBENCH_NOISEC_DIR=...`): SHA-256/512, BLAKE2b/2s, ChaCha20, Poly1305, the
ChaCha20-Poly1305 AEAD seal over 8 KiB and over a 64-byte message, and X25519 scalar
multiplication (the Noise_XX handshake hot path — four per side). Both sides are
compiled in this tree's release configuration into one binary and ranked head-to-head;
the "librats" rows run whatever libdegitx selects on the machine (SHA-NI, AVX2, …), so the
ratio is what the move changed there.

Each `baseline/noisec_*.c` shim `#define`-renames the upstream public symbols behind
an `nc_*`/`ncref_*` prefix (the variant is called `noisec` in the names) before
`#include`-ing the reference `.c` (as `<src/crypto/...>`, resolved against whatever
noise-c root is on the include path), exposing only the small one-shot API in
`baseline/noisec.h`. Nothing of noise-c is *built* — only those few `.c` files are
pulled in. The AEAD group pits libdegitx's `ChaCha20Poly1305` against the identical
RFC 8439 construction over the reference primitives.

Because these are C sources, the bench project enables the C language
(`project(librats_bench C CXX)`); the other suites are C++ only.

## The node suite — `bench_node`

Every other suite measures work. This one measures a node that is up and has
nothing to do, which should therefore cost almost nothing: how many threads it
keeps, how often they wake, what CPU that burns, and how long `start()` and
`stop()` take. Those are the figures a phone's battery and a test suite's wall
clock feel, and the first ones a threading change moves.

Two nodes, each built fresh for every round:

* **`bare`** — a `Node` and nothing else.
* **`full`** — every subsystem, wired as `src/main.cpp` wires them, kept off the
  network: the DHT bootstraps to a closed local port and asks no STUN server,
  Rendezvous keeps a server on a closed local port, and port mapping (which would
  change the router) is left out unless `--port-mapping` is given. mDNS is in and
  multicasts on the LAN. BitTorrent and storage are in: the bench tree builds
  librats with both.

| record | time | counters |
|---|---|---|
| `idle<bare\|full>` | CPU ns per second of idling | `thread_count`, `wakeups_per_s` (context switches of the whole process), `rss`, and on Windows `cycles_per_s` |
| `start<bare\|full>` | `Node::start()` | |
| `stop<bare\|full>` | `Node::stop()` | |

On Windows the CPU time advances in 15.6 ms clock ticks, too coarse for a process
meant to burn nearly nothing over a few seconds; read `cycles_per_s` there.
`--idle=<s>` sets the idle window (5 s), `--settle=<s>` the wait after `start()`
before it (2 s).

## Comparing builds — `run.py`, `compare.py`

```bash
python bench/run.py --bin bench/build/bin --out bench/results/<label>
# ...change something, rebuild...
python bench/run.py --bin bench/build/bin --out bench/results/<label2>
python bench/compare.py bench/results/<label> bench/results/<label2>
```

`run.py` runs every suite it finds with JSON output and writes
`<suite>.json`, the console report `<suite>.txt`, and `meta.json` (commit, dirty
tree, compiler, machine, arguments). The micro-suites get 7 rounds, the live
ones (`bench_transport`, `bench_node`) 3, and `bench_path` one, since it is
deterministic.

`compare.py` matches records by name and compares the median of their rounds.
A time is called a **regression** only when the median is worse by more than the
threshold (5 % by default) *and* the rounds do not overlap: every new round is
slower than every old one. A difference beyond the threshold with overlapping
rounds is shown as **noisy**. Counters are judged the same way when their
direction is known (allocations, syscalls, threads, wakeups, CPU, tail latency:
lower is better; MB/s: higher), and otherwise shown as **changed**. The exit code
is 1 when there is a regression.

Results only compare with results from the same machine and toolchain. Run
both sides on a quiet machine, close to each other in time.
