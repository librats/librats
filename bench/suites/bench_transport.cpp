// bench_transport.cpp — the two wires, end to end, head to head.
//
// Every other suite here measures a component against the implementation it
// replaced. This one measures a *path*: the same encrypted protocol carried by
// the kernel's TCP stack and by the library's own reliability layer over
// datagrams (src/librats/transport/udp_connection.{h,cpp} + udp_mux.{h,cpp}). A transport is
// only meaningful as a whole path — framing, congestion control, acknowledgement
// timing and syscall batching only make sense together — so nothing is mocked:
// two real librats::Node instances in this process, real loopback sockets, a real
// Noise_XX handshake, one reactor thread each.
//
// TCP is the reference side, and it is a *hard* one: it is a mature kernel stack
// with zero-copy loopback and no user-space packet accounting at all. The
// question this suite answers is therefore not "is our UDP faster" but:
//
//     what does moving reliability into user space actually cost, and where do
//     the two transports stop being interchangeable?
//
// The second half of that question is the more useful one. `Link` (src/librats/transport/
// link.h) promises that a peer over either wire is indistinguishable to every
// layer above; the experiments below are chosen to find the places where that
// promise is thin — dial cost, latency under delayed acks, and how big an
// application burst each wire absorbs before the connection is dropped as a slow
// consumer.
//
// ── What is measured ────────────────────────────────────────────────────────
//
//   dial        connect() → on_peer_connected. Exposes round trips spent before
//               the first byte of application data: TCP's connect + Noise_XX vs
//               Noise_XX alone over datagrams, whose dial is its first message.
//   rtt         strictly serial request/response of a small message. This is the
//               experiment that would catch a delayed acknowledgement landing on
//               the critical path (UdpConnection::kDelayedAck is 20 ms — an order of
//               magnitude above everything else here, so it cannot hide).
//   bulk        one-way transfer, paced so neither wire hits its high-water mark.
//               Reports MB/s and, more importantly, CPU-seconds per gigabyte:
//               throughput on loopback flatters a user-space stack, CPU per byte
//               does not.
//   small       many small frames. Per-packet costs dominate, which is where
//               syscall batching (sendmmsg/recvmmsg, kUdpBatchMax) and
//               segmentation offload (udp_io.h; --no-offload to compare) pay off.
//   idle        N connected peers doing nothing. The datagram side schedules
//               each stream at its own deadline rather than sweeping them, so
//               this is what a connected-but-silent stream still costs.
//   burst       the largest unpaced application burst the connection survives
//               before Connection::kDefaultSendHighWater drops it as a slow
//               consumer. The two wires differ sharply here — see the note at
//               bench_burst().
//   fallback    dialing a TCP-only node with UDP preferred: what the Happy-
//               Eyeballs race in node/dialer.h actually costs.
//
// ── Reading the numbers ─────────────────────────────────────────────────────
//
// CPU is whole-process: both nodes live here, so a figure covers sender *and*
// receiver. That is the honest number for a P2P node, which is usually both.
// Loopback has no loss, no reordering and an RTT near zero, so congestion
// control, retransmission and the selective-ack machinery are all measured at
// their cheapest — treat every UDP figure as a floor on cost, not a ceiling.
// Loss behaviour needs a lossy path (netem) and is deliberately out of scope.
//
// Build:  cmake -S bench -B bench/build && cmake --build bench/build --target bench_transport
// Run:    ./bench/build/bin/bench_transport
//
// Self-timing: framework/bench.h calibrates iteration counts against a wall-time
// target, which suits a nanosecond-scale loop and not a benchmark whose unit of
// work is a whole connection. Like bench_dht, this suite brings its own loop.

#include "framework/bench.h"

#include "librats/node/node.h"

#include <degitx/log/logger.hpp>
#include <degitx/log/sinks.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#if defined(_WIN32)
    #include <windows.h>
    #include <psapi.h>
#else
    #include <sys/resource.h>
    #include <unistd.h>   // isatty, sysconf(_SC_PAGESIZE)
#endif

using namespace librats;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace {

// ── Process counters ────────────────────────────────────────────────────────

/// CPU consumed by this process (user + system), in seconds. Whole-process on
/// purpose: both nodes run here, so one figure covers both ends of the link.
double cpu_seconds() {
#if defined(_WIN32)
    FILETIME creation, exit, kernel, user;
    if (!GetProcessTimes(GetCurrentProcess(), &creation, &exit, &kernel, &user)) return 0.0;
    const auto to_s = [](const FILETIME& ft) {
        ULARGE_INTEGER v;
        v.LowPart  = ft.dwLowDateTime;
        v.HighPart = ft.dwHighDateTime;
        return static_cast<double>(v.QuadPart) * 1e-7;  // 100 ns ticks
    };
    return to_s(kernel) + to_s(user);
#else
    rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_utime.tv_sec + ru.ru_utime.tv_usec * 1e-6 +
           ru.ru_stime.tv_sec + ru.ru_stime.tv_usec * 1e-6;
#endif
}

/// Resident set size in bytes, or 0 where we cannot ask. Used only as a delta
/// across a known number of connections, never as an absolute.
size_t resident_bytes() {
#if defined(_WIN32)
    PROCESS_MEMORY_COUNTERS pmc{};
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) return pmc.WorkingSetSize;
    return 0;
#elif defined(__linux__)
    // statm reports *pages*; field 2 is resident. /proc is the only portable-enough
    // way to get a current (not peak) figure — ru_maxrss is monotonic and useless
    // for a delta taken after an earlier, larger experiment.
    std::FILE* f = std::fopen("/proc/self/statm", "r");
    if (!f) return 0;
    unsigned long total = 0, resident = 0;
    const int n = std::fscanf(f, "%lu %lu", &total, &resident);
    std::fclose(f);
    if (n != 2) return 0;
    return static_cast<size_t>(resident) * static_cast<size_t>(sysconf(_SC_PAGESIZE));
#else
    return 0;
#endif
}

// ── Reporting ───────────────────────────────────────────────────────────────

bool g_color = false;

const char* col(const char* code) { return g_color ? code : ""; }

/// One comparison row. `lower_is_better` decides which way the verdict reads;
/// a zero on either side prints as "—" rather than a meaningless ratio.
void row(const char* label, double tcp, double udp, const char* unit,
         bool lower_is_better, const char* fmt = "%8.2f") {
    char tcp_s[64], udp_s[64];
    std::snprintf(tcp_s, sizeof(tcp_s), fmt, tcp);
    std::snprintf(udp_s, sizeof(udp_s), fmt, udp);

    std::string verdict = "—";
    if (tcp > 0 && udp > 0) {
        const double ratio = lower_is_better ? udp / tcp : tcp / udp;
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%5.2fx %s", ratio > 1.0 ? ratio : 1.0 / ratio,
                      ratio > 1.0 ? "worse" : "better");
        verdict = buf;
        if (g_color) verdict = std::string(ratio > 1.0 ? "\x1b[33m" : "\x1b[32m") + verdict + "\x1b[0m";
    }
    std::printf("  %-34s %10s %10s   %-6s  %s\n", label, tcp_s, udp_s, unit, verdict.c_str());
}

void header(const char* title) {
    std::printf("\n%s%s%s\n", col("\x1b[1m"), title, col("\x1b[0m"));
    std::printf("  %-34s %10s %10s   %-6s  %s\n", "", "TCP", "UDP", "unit", "UDP vs TCP");
    std::printf("  %-34s %10s %10s   %-6s  %s\n",
                "----------------------------------", "----------", "----------",
                "------", "------------");
}

double percentile(std::vector<double> v, double p) {
    if (v.empty()) return 0.0;
    std::sort(v.begin(), v.end());
    const double idx = p * (v.size() - 1);
    const size_t lo  = static_cast<size_t>(idx);
    const size_t hi  = (std::min)(lo + 1, v.size() - 1);
    return v[lo] + (idx - lo) * (v[hi] - v[lo]);
}

// ── Rig ─────────────────────────────────────────────────────────────────────

const char* wire(TransportKind k) { return k == TransportKind::Udp ? "UDP" : "TCP"; }

/// The congestion controller every datagram stream in this run uses (--cc).
CongestionAlgorithm g_cc = CongestionAlgorithm::Bbr;

/// Whether datagram sockets use segmentation offload (--no-offload turns it off).
bool g_offload = true;

/// A node configured to speak exactly one wire, so nothing can silently fall
/// back and measure the other transport under this one's name.
NodeConfig config_for(TransportKind kind, bool listen) {
    NodeConfig c;
    c.bind_address           = "127.0.0.1";
    c.protocol               = "bench-transport/1";
    c.security               = NodeConfig::Security::Noise;
    c.enable_listen          = listen;
    c.enable_tcp             = (kind == TransportKind::Tcp);
    c.enable_udp             = (kind == TransportKind::Udp);
    c.preferred_transport    = kind;
    c.congestion_control     = g_cc;
    c.udp_offload            = g_offload;
    c.max_peers              = 0;
    // The host-network monitor is a thread per node that has nothing to do with
    // the transport; it would show up as noise in the idle measurement.
    c.enable_network_monitor = false;
    return c;
}

/// About 200 us of real sleep. Under MinGW std::this_thread::sleep_for of less than
/// a millisecond returns at once, so a polling loop built on it spins a whole core,
/// and every CPU figure here — whole-process — charged that to the transport. A
/// high-resolution waitable timer (Windows 10 1803+) sleeps about as long as asked
/// without raising the system timer resolution for the nodes under test.
void nap() {
#if defined(_WIN32)
    #ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
        #define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002
    #endif
    static thread_local HANDLE timer =
        CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    LARGE_INTEGER due;
    due.QuadPart = -2000;   // relative, in 100 ns units
    if (timer && SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE)) {
        WaitForSingleObject(timer, INFINITE);
        return;
    }
#endif
    std::this_thread::sleep_for(200us);
}

template <typename Pred>
bool wait_for(Pred pred, std::chrono::milliseconds timeout = 10s) {
    const auto deadline = Clock::now() + timeout;
    while (Clock::now() < deadline) {
        if (pred()) return true;
        nap();
    }
    return pred();
}

/// Spin rather than sleep: the latencies under test here are microseconds, and a
/// condition-variable wakeup (5-10 us) would be most of what we are measuring.
template <typename Pred>
bool spin_for(Pred pred, std::chrono::milliseconds timeout = 5s) {
    const auto deadline = Clock::now() + timeout;
    while (!pred()) {
        if (Clock::now() >= deadline) return false;
        std::this_thread::yield();
    }
    return true;
}

/// A connected client→server pair over one wire, torn down in the right order.
struct Link2 {
    std::unique_ptr<Node> server;
    std::unique_ptr<Node> client;
    bool ok = false;

    Link2() = default;
    // Movable, not copyable: connect_pair() returns one by value, and the
    // user-declared destructor below would otherwise suppress the move.
    Link2(Link2&&) = default;
    Link2& operator=(Link2&&) = default;
    Link2(const Link2&) = delete;
    Link2& operator=(const Link2&) = delete;

    /// Client first: it holds the outbound connection, and stopping the listener
    /// out from under it would race the teardown.
    ~Link2() {
        if (client) client->stop();
        if (server) server->stop();
    }
};

/// Bring up a pair and wait until both ends agree they are connected. Handlers
/// must be registered before start(), so the caller passes them in.
template <typename ServerSetup, typename ClientSetup>
Link2 connect_pair(TransportKind kind, ServerSetup&& on_server, ClientSetup&& on_client) {
    Link2 link;
    link.server = std::make_unique<Node>(config_for(kind, /*listen=*/true));
    link.client = std::make_unique<Node>(config_for(kind, /*listen=*/false));

    on_server(*link.server);
    on_client(*link.client);

    if (!link.server->start() || !link.client->start()) return link;
    link.client->connect("127.0.0.1", link.server->listen_port());
    link.ok = wait_for([&] {
        return link.client->peer_count() == 1 && link.server->peer_count() == 1;
    });
    return link;
}

// ── Experiment: dial cost ───────────────────────────────────────────────────
//
// Time from connect() to on_peer_connected: everything spent before a single
// application byte can move.
//
// The datagram side is a round trip ahead by construction: TCP spends one in the
// kernel's three-way handshake before Noise_XX may start, while the datagram
// dial's first packet already IS the first Noise message (an Initial, see
// transport/udp_connection.h) — the handshake is the dial. On loopback that
// round trip is tens of microseconds and invisible next to node setup and the
// X25519 work; on a 100 ms path it is the whole difference.

struct DialResult { double median_ms = 0, p95_ms = 0; };

DialResult bench_dial(TransportKind kind, int dials) {
    Node server(config_for(kind, /*listen=*/true));
    if (!server.start()) return {};

    std::vector<double> samples;
    samples.reserve(static_cast<size_t>(dials));

    for (int i = 0; i < dials; ++i) {
        Node client(config_for(kind, /*listen=*/false));
        std::atomic<bool> up{false};
        client.on_peer_connected([&](Peer) { up.store(true, std::memory_order_release); });
        if (!client.start()) break;

        const auto t0 = Clock::now();
        client.connect("127.0.0.1", server.listen_port());
        const bool ok = spin_for([&] { return up.load(std::memory_order_acquire); });
        const double ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        client.stop();
        if (!ok) continue;

        if (i >= 2) samples.push_back(ms);  // first dials warm the allocator/page cache
        // Let the server retire the peer before the next dial, so a fresh dial is
        // never racing a teardown.
        wait_for([&] { return server.peer_count() == 0; }, 2s);
    }

    server.stop();
    return {percentile(samples, 0.50), percentile(samples, 0.95)};
}

// ── Experiment: request/response latency ────────────────────────────────────
//
// Strictly serial: one message out, wait for the echo, repeat. Nothing else is
// in flight, so nothing can carry an acknowledgement for free — which is the
// condition under which a delayed ack would show up. A UdpConnection sends an ACK
// at once for a packet out of order or one that opens or closes a hole in a
// stream, and otherwise every second packet; a ping-pong sends one packet per
// turn, so this is the shape that probes that rule hardest.

struct RttResult { double median_us = 0, p99_us = 0; };

RttResult bench_rtt(TransportKind kind, int iterations, size_t payload_size) {
    std::atomic<uint64_t> replies{0};

    Link2 link = connect_pair(
        kind,
        [](Node& server) {
            server.on("echo", [&server](Peer, ByteView payload) {
                server.broadcast("echo", payload);  // one peer; broadcast is the reply
            });
        },
        [&](Node& client) {
            client.on("echo", [&](Peer, ByteView) { replies.fetch_add(1, std::memory_order_release); });
        });
    if (!link.ok) return {};

    const std::string msg(payload_size, 'p');
    std::vector<double> samples;
    samples.reserve(static_cast<size_t>(iterations));

    for (int i = 0; i < iterations; ++i) {
        const uint64_t before = replies.load(std::memory_order_acquire);
        const auto     t0     = Clock::now();
        link.client->broadcast("echo", ByteView(msg));
        if (!spin_for([&] { return replies.load(std::memory_order_acquire) > before; }, 2s)) break;
        const double us = std::chrono::duration<double, std::micro>(Clock::now() - t0).count();
        if (i >= iterations / 10) samples.push_back(us);  // discard the warm-up tenth
    }

    return {percentile(samples, 0.50), percentile(samples, 0.99)};
}

// ── Experiment: bulk throughput ─────────────────────────────────────────────
//
// Paced: the sender never lets more than `credit` bytes go unacknowledged by the
// application. Without that, the two wires would be measured under different
// conditions — see bench_burst() for why — and this row is about steady-state
// cost, not about buffer limits.

struct BulkResult { double mb_per_s = 0, cpu_s_per_gb = 0; };

BulkResult bench_bulk(TransportKind kind, size_t total_bytes, size_t frame_size, size_t credit) {
    std::atomic<size_t> got{0};

    Link2 link = connect_pair(
        kind,
        [&](Node& server) {
            server.on("bulk", [&](Peer, ByteView p) {
                got.fetch_add(p.size(), std::memory_order_release);
            });
        },
        [](Node&) {});
    if (!link.ok) return {};

    const std::string chunk(frame_size, 'z');
    const size_t      frames = total_bytes / frame_size;

    const auto   t0 = Clock::now();
    const double c0 = cpu_seconds();
    for (size_t i = 0; i < frames; ++i) {
        link.client->broadcast("bulk", ByteView(chunk));
        const size_t sent = (i + 1) * frame_size;
        if (!spin_for([&] { return got.load(std::memory_order_acquire) + credit >= sent; }, 30s))
            return {};
    }
    if (!spin_for([&] { return got.load(std::memory_order_acquire) >= frames * frame_size; }, 30s))
        return {};

    const double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    const double cpu  = cpu_seconds() - c0;
    const double moved = static_cast<double>(frames) * frame_size;

    return {moved / 1e6 / secs, cpu / (moved / 1e9)};
}

// ── Experiment: small messages ──────────────────────────────────────────────
//
// Per-message costs rather than per-byte ones: framing, encryption, one trip
// through the send queue, and one packet on the wire.
//
// This is the row where the two wires diverge most, and the reason is NOT the
// one it looks like. Nagle is the obvious suspect — the library never sets
// TCP_NODELAY, and a window of small messages outstanding is exactly the shape
// that triggers it — and this comment used to say so. It is wrong. Setting
// TCP_NODELAY makes this row *worse*, measured, three runs of each build:
//
//     as built             TCP  50-72 k msg/s (16-22 us)   UDP 282-379 k msg/s
//     + TCP_NODELAY        TCP  19-20 k msg/s (57 us)      UDP 314-379 k
//     + deferred flush     TCP 592-656 k      (3.0-3.3 us) UDP 767-786 k
//     + both               TCP 733-906 k      (2.6-2.8 us) UDP 790-797 k
//
// Two measurements say why. The kernel's own segment counter (/proc/net/snmp)
// puts 200 k messages into 14'284 segments with Nagle on and 264'340 with it
// off, so Nagle is currently the ONLY thing coalescing small frames — turning it
// off just buys the receiver a wakeup per message. And strace counts 20'086
// sendmsg calls for 20'000 messages in BOTH builds: the syscall is paid per
// frame either way, because Connection::send() flushes write-through.
//
// So the real gap is that every frame costs its own trip into the kernel, and
// the datagram side partly escapes it on its own: consecutive small messages share
// one 1220-byte packet as frames of their lanes' streams, and UdpMux hands the
// socket a batch of them per syscall. The TCP path has
// neither and leans entirely on Nagle to do that batching for it. Deferring the
// flush to the end of a reactor turn brings the two wires to ~1.1-1.3x of each
// other, which is what Link promises — and only THEN is TCP_NODELAY worth
// setting, for a further ~30%.
//
// The rtt row above can show none of this: a strict ping-pong has one frame in
// flight, so there is nothing to coalesce and nothing to batch. The two rows
// have to be read together.

struct SmallResult { double msgs_per_s = 0, cpu_us_per_msg = 0; };

SmallResult bench_small(TransportKind kind, int count, size_t size, int credit_msgs) {
    std::atomic<int> got{0};

    Link2 link = connect_pair(
        kind,
        [&](Node& server) {
            server.on("small", [&](Peer, ByteView) { got.fetch_add(1, std::memory_order_release); });
        },
        [](Node&) {});
    if (!link.ok) return {};

    const std::string msg(size, 'm');

    const auto   t0 = Clock::now();
    const double c0 = cpu_seconds();
    for (int i = 0; i < count; ++i) {
        link.client->broadcast("small", ByteView(msg));
        if (!spin_for([&] { return got.load(std::memory_order_acquire) + credit_msgs >= i + 1; }, 30s))
            return {};
    }
    if (!spin_for([&] { return got.load(std::memory_order_acquire) >= count; }, 30s)) return {};

    const double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    const double cpu  = cpu_seconds() - c0;
    return {count / secs, cpu * 1e6 / count};
}

// ── Experiment: idle cost ───────────────────────────────────────────────────
//
// N connected peers with no traffic at all. TCP's cost here is a poll that never
// fires. The datagram side runs UdpMux::tick() from the reactor loop, but that is
// a single comparison against the earliest scheduled deadline unless something has
// actually come due — an idle stream schedules itself one keep-alive ahead. This
// row is what is left of that: the reactor's own idle poll cap, plus the keep-alive
// traffic itself.
//
// Also reports resident memory. Each peer here is a whole Node, so the figure
// covers both ends — and on the datagram side most of the difference is not
// per-stream at all but per-*node*: UdpMux allocates its batches up front and
// keeps them for life (UdpSendBatch + UdpRecvBatch, udp_io.h). Neither is zeroed,
// so what is resident is only what traffic has written — even the 2 MiB a
// coalescing receive batch reserves. A stream itself starts nearly empty — its
// queues and reorder map only grow to what is actually outstanding.

struct IdleResult { double cpu_percent_core = 0, bytes_per_peer = 0; };

IdleResult bench_idle(TransportKind kind, int peers, std::chrono::milliseconds window) {
    Node server(config_for(kind, /*listen=*/true));
    if (!server.start()) return {};

    const size_t rss_before = resident_bytes();

    std::vector<std::unique_ptr<Node>> clients;
    clients.reserve(static_cast<size_t>(peers));
    for (int i = 0; i < peers; ++i) {
        clients.push_back(std::make_unique<Node>(config_for(kind, /*listen=*/false)));
        if (!clients.back()->start()) break;
        clients.back()->connect("127.0.0.1", server.listen_port());
    }
    if (!wait_for([&] { return server.peer_count() >= static_cast<size_t>(peers); }, 30s)) {
        for (auto& c : clients) c->stop();
        server.stop();
        return {};
    }

    const size_t rss_after = resident_bytes();

    const double c0 = cpu_seconds();
    const auto   t0 = Clock::now();
    std::this_thread::sleep_for(window);
    const double cpu  = cpu_seconds() - c0;
    const double secs = std::chrono::duration<double>(Clock::now() - t0).count();

    for (auto& c : clients) c->stop();
    server.stop();

    // Each peer is a full Node here (its own reactor), so the per-peer figure
    // covers both ends of the connection — it is an upper bound on what one peer
    // costs a server, not the connection's own footprint.
    const double per_peer = (rss_after > rss_before)
                                ? static_cast<double>(rss_after - rss_before) / peers
                                : 0.0;
    return {100.0 * cpu / secs, per_peer};
}

// ── Experiment: burst tolerance ─────────────────────────────────────────────
//
// How much an application can hand the connection in one unpaced go before it is
// dropped with CloseReason::SlowConsumer.
//
// Neither wire lets the kernel absorb a burst any more. On TCP the socket holds
// no more than TCP_NOTSENT_LOWAT unsent (see Reactor::adopt), so that queued
// messages stay where they can still be reordered by priority; on the datagram
// side the connection's lanes hold it and drain only as fast as cwnd/RTT and the
// peer's flow-control window allow. Either way the remainder waits in the
// transport's queue until it crosses
// Connection::kDefaultSendHighWater (8 MiB) and the peer is dropped — unless the
// application heeds send()'s answer and on_peer_writable, which is what they are
// for. What this row reports is how far an application that ignores both gets.
// It is a race between the offering thread and the reactor, so read it as an
// order of magnitude.

double bench_burst(TransportKind kind, size_t frame_size, size_t cap_bytes) {
    std::atomic<bool>   dropped{false};
    std::atomic<size_t> got{0};

    Link2 link = connect_pair(
        kind,
        [&](Node& server) {
            server.on("burst", [&](Peer, ByteView p) {
                got.fetch_add(p.size(), std::memory_order_release);
            });
        },
        [&](Node& client) {
            client.on_peer_disconnected([&](const PeerId&, CloseReason) {
                dropped.store(true, std::memory_order_release);
            });
        });
    if (!link.ok) return 0;

    const std::string chunk(frame_size, 'b');
    size_t offered = 0;
    while (offered < cap_bytes && !dropped.load(std::memory_order_acquire)) {
        link.client->broadcast("burst", ByteView(chunk));
        offered += frame_size;
    }
    // The drop is decided on a reactor thread and may land just after the loop.
    wait_for([&] { return dropped.load(std::memory_order_acquire); }, 500ms);

    return dropped.load(std::memory_order_acquire) ? static_cast<double>(offered) : 0.0;
}

// ── Experiment: the fallback race ───────────────────────────────────────────
//
// A node that speaks only TCP, dialed by a node that prefers UDP. The Happy-
// Eyeballs race in node/dialer.h starts UDP at t=0 and brings TCP in after
// NodeConfig::transport_fallback_ms; whichever handshake finishes first wins and
// the loser is closed with CloseReason::DialSuperseded.
//
// Two dials are timed, because only one of them has to cost what it costs:
//
//   cold   — the first dial to a peer nobody has ever talked to. Paying the
//            fallback delay is inherent: there is nothing to go on.
//   re-dial — dialing the same address again, after a connection to it has
//            already completed and reported (via IdentifyMessage::transports)
//            that the peer is TCP-only.
//
// The gap between the two is the whole point. A re-dial should cost nothing like
// a cold one: Node::handle_identify hands the transports bitmask to
// Dialer::remember(), keyed by the address rather than by the peer — so it
// outlives the disconnect that erases the PeerTable entry — and the next dial to
// that address starts with the transport the peer actually has. The fallback
// timer is still armed behind it, because the knowledge can be stale, but it
// never fires when the hint is right.
//
// A re-dial back up at the cold figure would mean that path has been broken:
// either identify is not reaching the dialer, or the address the reconnect uses
// is not the one that was recorded.

struct FallbackResult { double cold_ms = 0, warm_ms = 0; uint32_t configured_ms = 0; };

FallbackResult bench_fallback(uint32_t fallback_ms) {
    FallbackResult out;
    out.configured_ms = fallback_ms;

    // A TCP-only listener, on a port we pin so the re-dial targets the SAME
    // address the first dial did — otherwise the second dial is a different
    // target and proves nothing. Bind once on an ephemeral port to find a free
    // one, then reuse that number for the node that is actually measured.
    uint16_t port = 0;
    {
        Node probe(config_for(TransportKind::Tcp, /*listen=*/true));
        if (!probe.start()) return out;
        port = probe.listen_port();
        probe.stop();
    }

    NodeConfig server_cfg  = config_for(TransportKind::Tcp, /*listen=*/true);  // TCP only
    server_cfg.listen_port = port;

    auto server = std::make_unique<Node>(server_cfg);
    if (!server->start()) return out;

    NodeConfig client_cfg            = config_for(TransportKind::Udp, /*listen=*/false);
    client_cfg.enable_tcp            = true;   // both offered...
    client_cfg.enable_udp            = true;
    client_cfg.preferred_transport   = TransportKind::Udp;  // ...UDP tried first
    client_cfg.transport_fallback_ms = fallback_ms;

    Node client(client_cfg);
    std::atomic<int> ups{0};
    client.on_peer_connected([&](Peer) { ups.fetch_add(1, std::memory_order_release); });
    if (!client.start()) { server->stop(); return out; }

    const auto dial_once = [&](double& into) {
        const int  before = ups.load(std::memory_order_acquire);
        const auto t0     = Clock::now();
        client.connect("127.0.0.1", port);
        if (wait_for([&] { return ups.load(std::memory_order_acquire) > before; }, 30s))
            into = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
    };

    dial_once(out.cold_ms);

    // Wait for the identify to actually land before tearing the peer down.
    //
    // Not a formality: on Noise_XX the initiator is established a message earlier
    // than the responder, so on_peer_connected — which is what dial_once waits for
    // — fires on this side before the peer has even finished its own handshake,
    // let alone sent its identify. Dropping the server here would measure a
    // re-dial to a peer this node never actually learned anything about, which is
    // the cold case wearing the warm case's name. A non-zero transports mask is
    // exactly the fact the re-dial is supposed to exploit, so it is the condition
    // worth waiting on.
    wait_for([&] {
        const std::vector<PeerInfo> known = client.peers();
        return !known.empty() && known.front().supported_transports != PeerTransportNone;
    }, 5s);

    // Drop the connection but keep the client node alive, so the second dial is
    // made by a node that has already completed a connection to this address and
    // seen its identify. There is no public disconnect(), so the listener is
    // replaced instead — same port, so the dial target is unchanged.
    server->stop();
    server.reset();
    wait_for([&] { return client.peer_count() == 0; }, 5s);

    server = std::make_unique<Node>(server_cfg);
    if (!server->start()) { client.stop(); return out; }

    dial_once(out.warm_ms);

    client.stop();
    server->stop();
    return out;
}

// ── Remote mode: the same experiments over a real path ──────────────────────
//
// Everything above runs both ends in this process over 127.0.0.1. That is the
// only way to get a controlled A/B of two transports — same CPU, same clock, no
// third party in the middle — but it is also the one path on which most of what
// the datagram stack exists for is invisible. Loopback has no propagation delay
// for an ack to hide behind, no MTU to size a packet against, no loss for the
// SACK path to repair, no reordering, and no middlebox holding a mapping. Slow
// start never ends, the retransmit queue never has an entry in it, and the RTO
// never fires. Every UDP figure above is a floor on cost for exactly that reason.
//
// This mode answers the other half by running the same experiments against a
// *second copy of this binary* on another host:
//
//     there:  ./bench_transport --serve              # stays up, prints its port
//     here:   ./bench_transport --connect HOST:PORT  # measures, prints, exits
//
// Both ends must agree on --protocol (it is bound into the Noise handshake, so a
// mismatch cannot complete a handshake at all) and the responder must be
// reachable on that port over both wires if both are to be measured.
//
// ── What changes when the path is real ──────────────────────────────────────
//
// The measurements are the same shape, but three of them mean something they
// could not mean on loopback:
//
//   dial      now counts *round trips*, not microseconds of node setup. TCP
//             spends connect + Noise_XX; the datagram side Noise_XX alone, its
//             Initial carrying the first Noise message — one RTT less per dial.
//   live      only means anything here: 30 fps of video as live messages
//             (SendOptions::lifetime) over a path that can lose and delay them.
//             How many frames arrive, how many the sender gave up on, and how
//             long a whole frame takes there and an echo of it back.
//   rtt       min is the path itself, median is the path plus this stack, and
//             the gap between median and p99 is queueing — either the network's
//             or ours. A p99 near 20 ms on an otherwise fast path is
//             UdpConnection::kDelayedAck landing on the critical path, which no
//             amount of loopback testing will show you.
//   bulk      throughput here is bounded by the path, so the two wires converge
//             on a link that is not the bottleneck — and diverge exactly where
//             congestion control, loss recovery and pacing start to matter,
//             which is the comparison loopback cannot make.
//
// CPU is still whole-process, but in this mode a process is ONE end, so the
// per-gigabyte figures are per-node — a cleaner number than the combined one
// above, and directly comparable between the upload row (sender) and the
// download row (receiver).
//
// ── The wire between the two copies ─────────────────────────────────────────
//
// Six application channels, deliberately tiny:
//
//   "echo"  responder returns the payload verbatim               → rtt
//   "data"  bulk/small payload in either direction; the receiver counts it
//   "ack"   [u64 bytes][u64 msgs] LE, cumulative, from the receiver of "data"
//   "ctl"   ASCII: "flush" (ack now), "push <bytes> <frame> <credit>" (send that
//           much back to me), "push-done", "live <s> <mbps> <ms> <adapt>" (send
//           me that video back while I send mine), "live-report <figures>"
//   "live"  a live video frame: [u32 frame][u64 sent, sender's clock, us] then
//           padding; whoever receives it returns those 12 bytes, reliably, on
//   "live-ack"                                                    → live
//
// The acks are what make a one-way measurement honest over a path with delay.
// They serve two purposes at once: they pace the sender (never more than
// `credit` bytes unacknowledged, so neither wire is measured while it is being
// dropped as a slow consumer — see bench_burst) and they are how the sender
// knows the transfer actually landed rather than merely left. Channels are
// multiplexed onto one ordered stream, so a "flush" sent after the last data
// frame is delivered after it: the final ack is exact, not a guess.

namespace remote {

// ── Options ─────────────────────────────────────────────────────────────────

struct Options {
    enum class Role { Loopback, Serve, Connect };
    Role        role     = Role::Loopback;
    std::string host;                              ///< --connect target
    uint16_t    port     = 9977;
    std::string bind;                              ///< "" = dual-stack wildcard
    std::string protocol = "bench-transport/1";
    bool        tcp      = true;                   ///< wires to offer (serve) / measure (connect)
    bool        udp      = true;

    size_t bulk_bytes   = 16u * 1024 * 1024;
    size_t frame_bytes  = 16u * 1024;
    size_t credit_bytes = 4u * 1024 * 1024;
    size_t rtt_payload   = 64;
    int    rtt_turns     = 200;
    int    small_count   = 20000;
    size_t small_bytes   = 256;
    int    small_credit  = 512;
    int    dials         = 8;
    int    live_secs     = 10;     ///< 0 skips the live phase
    double live_mbps     = 4;
    int    live_ms       = 150;
    bool   live_adapt    = false;  ///< sized to the estimate, first thing on the connection
    bool   live_duplex   = false;  ///< the responder sends the same video back: a call
    bool   live_fresh    = false;  ///< fixed-rate video, first thing on the connection

    bool   help          = false;
};

constexpr auto kConnectTimeout = 20s;
constexpr auto kBulkTimeout    = 300s;

/// How much a receiver lets accumulate before it acknowledges. Small enough that
/// a sender paced by acks is never starved by the ack cadence itself, large
/// enough that the reverse direction stays negligible next to the forward one.
constexpr uint64_t kAckBytes = 128u * 1024;
constexpr uint64_t kAckMsgs  = 64;

// ── Ack payload ─────────────────────────────────────────────────────────────

void put_u64(std::string& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

uint64_t get_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

/// The part of a live frame the responder echoes: [u32 frame][u64 sent us].
constexpr size_t kLiveHeader = 12;

/// The measuring side's clock, in microseconds, for live frames' send stamps.
/// Only ever compared with itself: the echo comes back to the clock that stamped it.
double now_us() {
    return std::chrono::duration<double, std::micro>(Clock::now().time_since_epoch()).count();
}

// ── Per-peer state ──────────────────────────────────────────────────────────
//
// Both ends run the same endpoint: the responder may be receiving an upload
// while pushing a download, and the client is the mirror of that. So the
// counters are per peer and per direction, not per role.

struct Session {
    std::atomic<uint64_t> in_bytes{0};      ///< "data" bytes we have received
    std::atomic<uint64_t> in_msgs{0};
    std::atomic<uint64_t> acked_bytes{0};   ///< what the far end says it received
    std::atomic<uint64_t> acked_msgs{0};
    std::atomic<uint64_t> echoes{0};        ///< "echo" replies seen
    std::atomic<bool>     alive{true};

    /// Round trips of live frames whose echo came back, ms: sent → delivered
    /// whole → echoed; and the far end's "live-report" of the video it sent back.
    std::mutex            live_mutex;
    std::vector<double>   live_rtts;
    std::string           live_report;

    // Reactor thread only: the last counters we sent an ack for.
    uint64_t sent_ack_bytes = 0;
    uint64_t sent_ack_msgs  = 0;
};

// ── Video ───────────────────────────────────────────────────────────────────

/// 30 frames a second, a keyframe kKeyWeight times a frame's size every kGop.
constexpr int kFps = 30, kGop = 60, kKeyWeight = 5;

/// What one run of video sent.
struct VideoSent {
    int      frames = 0;
    uint64_t bytes  = 0;
    double   full_s = -1;   ///< adaptive: s until it ran at its ceiling; <0 never
};

/// `secs` of video to `to`, each frame a live message of `ms` stamped with its
/// number and send time for the echo: at `mbps`, or with `adapt` at 90% of
/// PathStats::bandwidth_bps, read every 100 ms, from 1 Mbit/s up to `mbps` — as
/// an application that takes the estimate for the path's capacity would.
VideoSent send_video(Node& node, const PeerId& to, int secs, double mbps, int ms, bool adapt,
                     const std::atomic<bool>& alive) {
    const double ceiling = mbps * 1e6;
    double       rate    = adapt ? (std::min)(ceiling, 1e6) : ceiling;
    SendOptions live;
    live.lifetime = std::chrono::milliseconds(ms);

    VideoSent   sent;
    sent.frames = secs * kFps;
    std::string frame;
    auto next = Clock::now();
    for (int n = 0; n < sent.frames && alive.load(std::memory_order_acquire); ++n) {
        std::this_thread::sleep_until(next);
        next += std::chrono::microseconds(1000000 / kFps);
        if (adapt && n % 3 == 0) {
            const auto st = node.path_stats(to);
            if (st && st->bandwidth_bps > 0) rate = (std::max)(150e3, (std::min)(st->bandwidth_bps * 0.9, ceiling));
            if (rate >= ceiling && sent.full_s < 0) sent.full_s = n / double(kFps);
        }
        const double unit  = rate / 8 * kGop / kFps / (kGop - 1 + kKeyWeight);
        const size_t bytes = static_cast<size_t>(unit * (n % kGop == 0 ? kKeyWeight : 1));
        frame.assign((std::max)(bytes, kLiveHeader), 'v');
        sent.bytes += frame.size();
        const uint64_t stamp = static_cast<uint64_t>(now_us());
        for (int i = 0; i < 4; ++i) frame[i] = static_cast<char>((static_cast<uint32_t>(n) >> (8 * i)) & 0xff);
        for (int i = 0; i < 8; ++i) frame[4 + i] = static_cast<char>((stamp >> (8 * i)) & 0xff);
        node.send(to, "live", ByteView(frame), live);
    }
    return sent;
}

/// What became of a run of video, read by the end that sent it: the echoes that
/// came back, and what its connection gave up on and repaired since `before`.
struct LiveFigures {
    double delivered = 0, expired = 0;    ///< % of frames
    double repair = 0;                    ///< repair symbols sent, % of the video
    double rtt_median_ms = 0, rtt_p99_ms = 0;
    double mbps   = 0;                    ///< video produced, mean
    double full_s = -1;                   ///< adaptive: s until it ran at its ceiling; <0 never
};

LiveFigures live_figures(Node& node, const PeerId& to, Session& s, const VideoSent& sent, int secs,
                         const std::optional<PathStats>& before) {
    std::vector<double> rtts;
    {
        std::lock_guard<std::mutex> lock(s.live_mutex);
        rtts = s.live_rtts;
    }
    LiveFigures f;
    f.delivered     = rtts.size() * 100.0 / sent.frames;
    f.mbps          = sent.bytes * 8.0 / secs / 1e6;
    f.full_s        = sent.full_s;
    f.rtt_median_ms = percentile(rtts, 0.50);
    f.rtt_p99_ms    = percentile(rtts, 0.99);
    const auto after = node.path_stats(to);
    if (after) f.expired = (after->live_expired - (before ? before->live_expired : 0)) * 100.0 / sent.frames;
    if (after && sent.bytes)
        f.repair = (after->live_repair_bytes - (before ? before->live_repair_bytes : 0)) * 100.0 / sent.bytes;
    return f;
}

/// Installs the four channels on a node and keeps a Session per peer. The
/// responder additionally serves "ctl", which is the only asymmetry.
class Endpoint {
public:
    Endpoint(Node& node, bool responder, bool verbose)
        : node_(node), responder_(responder), verbose_(verbose) {}

    ~Endpoint() {
        // The node must already be stopped: these threads send through it.
        for (auto& p : pushers_)
            if (p.thread.joinable()) p.thread.join();
    }

    /// Register everything. Handlers run on a reactor thread, so this must be
    /// called before Node::start().
    void install() {
        node_.on_peer_connected([this](const Peer& p) {
            auto s = session(p.id());
            if (verbose_)
                std::printf("  peer up    %s\n", p.id().short_hex().c_str());
            (void)s;
        });
        node_.on_peer_disconnected([this](const PeerId& id, CloseReason) {
            std::lock_guard<std::mutex> lock(mutex_);
            auto it = sessions_.find(id);
            if (it != sessions_.end()) {
                it->second->alive.store(false, std::memory_order_release);
                sessions_.erase(it);
            }
            if (verbose_) std::printf("  peer down  %s\n", id.short_hex().c_str());
        });

        node_.on("echo", [this](const Peer& p, ByteView payload) {
            if (responder_) p.send("echo", payload);
            else            session(p.id())->echoes.fetch_add(1, std::memory_order_release);
        });

        node_.on("data", [this](const Peer& p, ByteView payload) {
            auto s = session(p.id());
            const uint64_t bytes = s->in_bytes.fetch_add(payload.size(), std::memory_order_release)
                                   + payload.size();
            const uint64_t msgs  = s->in_msgs.fetch_add(1, std::memory_order_release) + 1;
            if (bytes - s->sent_ack_bytes >= kAckBytes || msgs - s->sent_ack_msgs >= kAckMsgs)
                send_ack(p, *s, bytes, msgs);
        });

        // Either end: the client receives frames too when the responder sends its
        // video back (--live-duplex), and it is the responder that measures those.
        node_.on("live", [](const Peer& p, ByteView payload) {
            if (payload.size() >= kLiveHeader) p.send("live-ack", ByteView(payload.data(), kLiveHeader));
        });

        node_.on("live-ack", [this](const Peer& p, ByteView payload) {
            if (payload.size() < kLiveHeader) return;
            uint64_t sent_us = 0;
            for (int i = 0; i < 8; ++i) sent_us |= static_cast<uint64_t>(payload.data()[4 + i]) << (8 * i);
            const double ms = (now_us() - static_cast<double>(sent_us)) / 1000.0;
            auto s = session(p.id());
            std::lock_guard<std::mutex> lock(s->live_mutex);
            s->live_rtts.push_back(ms);
        });

        node_.on("ack", [this](const Peer& p, ByteView payload) {
            if (payload.size() < 16) return;
            auto s = session(p.id());
            s->acked_bytes.store(get_u64(payload.data()),     std::memory_order_release);
            s->acked_msgs.store (get_u64(payload.data() + 8), std::memory_order_release);
        });

        node_.on("ctl", [this](const Peer& p, ByteView payload) {
            const std::string cmd(reinterpret_cast<const char*>(payload.data()), payload.size());
            auto s = session(p.id());
            if (cmd == "flush") {
                // Ordered behind every "data" frame that preceded it, so this ack
                // is the exact end of the transfer rather than a sample of it.
                send_ack(p, *s, s->in_bytes.load(std::memory_order_acquire),
                         s->in_msgs.load(std::memory_order_acquire));
                return;
            }
            if (cmd.rfind("live-report ", 0) == 0) {
                std::lock_guard<std::mutex> lock(s->live_mutex);
                s->live_report = cmd;
                return;
            }
            if (!responder_) return;
            unsigned long long total = 0, frame = 0, credit = 0;
            if (std::sscanf(cmd.c_str(), "push %llu %llu %llu", &total, &frame, &credit) == 3)
                start_push(p.id(), s, static_cast<size_t>(total), static_cast<size_t>(frame),
                           static_cast<size_t>(credit));
            int secs = 0, ms = 0, adapt = 0;
            double mbps = 0;
            if (std::sscanf(cmd.c_str(), "live %d %lf %d %d", &secs, &mbps, &ms, &adapt) == 4 &&
                secs > 0 && secs <= 600 && mbps > 0 && mbps <= 1000 && ms > 0 && ms <= 10000)
                start_live(p.id(), s, secs, mbps, ms, adapt != 0);
        });
    }

    std::shared_ptr<Session> session(const PeerId& id) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = sessions_.find(id);
        if (it != sessions_.end()) return it->second;
        return sessions_.emplace(id, std::make_shared<Session>()).first->second;
    }

private:
    void send_ack(const Peer& p, Session& s, uint64_t bytes, uint64_t msgs) {
        std::string payload;
        payload.reserve(16);
        put_u64(payload, bytes);
        put_u64(payload, msgs);
        p.send("ack", ByteView(payload));
        s.sent_ack_bytes = bytes;
        s.sent_ack_msgs  = msgs;
    }

    /// Serve a "push": send `total` bytes back to the requester, paced by the
    /// acks it sends us. Off the reactor thread — a reactor callback that blocked
    /// on flow control would deadlock the connection it is waiting on.
    void start_push(PeerId to, std::shared_ptr<Session> s, size_t total, size_t frame,
                    size_t credit) {
        if (frame == 0 || total == 0) return;
        if (verbose_)
            std::printf("  push       %.1f MiB -> %s\n", total / (1024.0 * 1024.0),
                        to.short_hex().c_str());

        reap_pushers();
        Pusher pusher;
        auto   finished = pusher.finished;
        pusher.thread = std::thread([this, to, s, total, frame, credit, finished] {
            const std::string chunk(frame, 'd');
            size_t sent = 0;
            while (sent < total && s->alive.load(std::memory_order_acquire)) {
                const bool room = wait_for(
                    [&] {
                        return !s->alive.load(std::memory_order_acquire) ||
                               s->acked_bytes.load(std::memory_order_acquire) + credit >= sent;
                    },
                    kBulkTimeout);
                if (!room) break;
                node_.send(to, "data", ByteView(chunk));
                sent += frame;
            }
            const std::string done = "push-done";
            node_.send(to, "ctl", ByteView(done));
            finished->store(true, std::memory_order_release);
        });
        pushers_.push_back(std::move(pusher));
    }

    /// Serve a "live": send the same video back over the same seconds, and once
    /// its echoes are in, report what became of it. Off the reactor thread, as a
    /// push is.
    void start_live(PeerId to, std::shared_ptr<Session> s, int secs, double mbps, int ms, bool adapt) {
        if (verbose_)
            std::printf("  live       %d s at %s%.1f Mbit/s -> %s\n", secs, adapt ? "up to " : "", mbps,
                        to.short_hex().c_str());
        reap_pushers();
        Pusher pusher;
        auto   finished = pusher.finished;
        pusher.thread = std::thread([this, to, s, secs, mbps, ms, adapt, finished] {
            {
                std::lock_guard<std::mutex> lock(s->live_mutex);
                s->live_rtts.clear();
            }
            const auto      before = node_.path_stats(to);
            const VideoSent sent   = send_video(node_, to, secs, mbps, ms, adapt, s->alive);
            // Long enough for the last frame's lifetime, its echo, and a sample of the path.
            std::this_thread::sleep_for(std::chrono::milliseconds(ms) + 1s);
            const LiveFigures f = live_figures(node_, to, *s, sent, secs, before);
            char report[192];
            std::snprintf(report, sizeof(report), "live-report %.3f %.3f %.3f %.3f %.3f %.3f %.3f",
                          f.delivered, f.expired, f.repair, f.rtt_median_ms, f.rtt_p99_ms, f.mbps, f.full_s);
            node_.send(to, "ctl", ByteView(std::string(report)));
            finished->store(true, std::memory_order_release);
        });
        pushers_.push_back(std::move(pusher));
    }

    /// Retire the threads of earlier pushes before starting one more, so a
    /// responder left up across many runs does not accumulate them. Only the
    /// reactor thread gets here, and it is the only writer of pushers_.
    void reap_pushers() {
        pushers_.erase(std::remove_if(pushers_.begin(), pushers_.end(),
                                      [](Pusher& p) {
                                          if (!p.finished->load(std::memory_order_acquire))
                                              return false;
                                          p.thread.join();
                                          return true;
                                      }),
                       pushers_.end());
    }

    /// A push or a live run in flight, plus the flag its thread sets on the way
    /// out so a later one can join it instead of leaving the handle behind.
    struct Pusher {
        std::thread                        thread;
        std::shared_ptr<std::atomic<bool>> finished = std::make_shared<std::atomic<bool>>(false);
    };

    Node&      node_;
    const bool responder_;
    const bool verbose_;

    std::mutex mutex_;
    std::unordered_map<PeerId, std::shared_ptr<Session>, PeerId::Hash> sessions_;
    std::vector<Pusher> pushers_;
};

// ── Node configuration for a real interface ─────────────────────────────────

NodeConfig remote_config(const Options& o, bool listen, bool tcp, bool udp) {
    NodeConfig c;
    c.bind_address           = o.bind;
    c.protocol               = o.protocol;
    c.security               = NodeConfig::Security::Noise;
    c.enable_listen          = listen;
    c.listen_port            = listen ? o.port : 0;
    c.enable_tcp             = tcp;
    c.enable_udp             = udp;
    c.preferred_transport    = udp ? TransportKind::Udp : TransportKind::Tcp;
    c.congestion_control     = g_cc;
    c.udp_offload            = g_offload;
    // Only ever one wire is enabled on the measuring side, so there is nothing to
    // race — and a fallback that could quietly switch wires would report one
    // transport's numbers under the other's name.
    c.transport_fallback_ms  = 0;
    c.max_peers              = 0;
    c.enable_network_monitor = false;
    // Each side reads what its sender dropped of the live frames — the responder
    // too, for the video it sends back — and an adaptive one its estimate.
    c.path_sample_ms = 100;
    return c;
}

// ── The responder ───────────────────────────────────────────────────────────

volatile std::sig_atomic_t g_stop = 0;

void on_signal(int) { g_stop = 1; }

int serve(const Options& o) {
    Node node(remote_config(o, /*listen=*/true, o.tcp, o.udp));
    Endpoint endpoint(node, /*responder=*/true, /*verbose=*/true);
    endpoint.install();

    if (!node.start()) {
        std::fprintf(stderr, "bench_transport: cannot listen on port %u\n",
                     static_cast<unsigned>(o.port));
        return 1;
    }

    const uint8_t t = node.transports();
    std::printf("%sbench_transport responder%s\n", col("\x1b[1m"), col("\x1b[0m"));
    std::printf("  listening on port %u  (%s%s%s)\n", static_cast<unsigned>(node.listen_port()),
                (t & PeerTransportTcp) ? "TCP" : "",
                ((t & PeerTransportTcp) && (t & PeerTransportUdp)) ? " + " : "",
                (t & PeerTransportUdp) ? "UDP" : "");
    std::printf("  protocol  %s\n", o.protocol.c_str());
    std::printf("  peer id   %s\n", node.local_id().short_hex().c_str());
    std::printf("\n  run on the other host:\n"
                "    ./bench_transport --connect <this-host>:%u%s%s\n\n"
                "  waiting (Ctrl-C to stop)\n",
                static_cast<unsigned>(node.listen_port()),
                o.protocol == "bench-transport/1" ? "" : " --protocol ",
                o.protocol == "bench-transport/1" ? "" : o.protocol.c_str());

    std::signal(SIGINT, on_signal);
#if defined(SIGTERM)
    std::signal(SIGTERM, on_signal);
#endif
    while (g_stop == 0) std::this_thread::sleep_for(100ms);

    std::printf("\nstopping\n");
    node.stop();
    return 0;
}

// ── The measuring side ──────────────────────────────────────────────────────

struct Run {
    bool        attempted = false;
    bool        connected = false;
    std::string remote_id;
    std::string failure;

    double dial_median_ms = 0, dial_p95_ms = 0;
    double rtt_min_ms = 0, rtt_median_ms = 0, rtt_p99_ms = 0;
    double up_mb_s = 0, up_cpu_s_gb = 0;
    double down_mb_s = 0, down_cpu_s_gb = 0;
    double small_msgs_s = 0;
    LiveFigures live;                ///< our video
    LiveFigures back;                ///< --live-duplex: the responder's, as it reported it
    bool        back_reported = false;
};

/// One connected client node, plus the endpoint whose handlers it runs.
struct Wire {
    std::unique_ptr<Endpoint> endpoint;   // declared first: destroyed last
    std::unique_ptr<Node>     node;
    PeerId                    remote;
    std::shared_ptr<Session>  session;
    bool                      ok = false;

    Wire() = default;
    // Movable, not copyable — open_wire() returns one by value, and the
    // user-declared destructor below would otherwise suppress the move (Link2
    // above carries the same note for the same reason).
    Wire(Wire&&) = default;
    Wire& operator=(Wire&&) = default;
    Wire(const Wire&) = delete;
    Wire& operator=(const Wire&) = delete;

    ~Wire() {
        if (node) node->stop();           // joins the reactors before anything is freed
    }
};

Wire open_wire(TransportKind kind, const Options& o) {
    Wire w;
    w.node = std::make_unique<Node>(
        remote_config(o, /*listen=*/false, kind == TransportKind::Tcp, kind == TransportKind::Udp));
    w.endpoint = std::make_unique<Endpoint>(*w.node, /*responder=*/false, /*verbose=*/false);
    w.endpoint->install();

    std::atomic<bool> up{false};
    w.node->on_peer_connected([&](const Peer&) { up.store(true, std::memory_order_release); });
    if (!w.node->start()) return w;

    w.node->connect(o.host, o.port);
    if (!wait_for([&] { return up.load(std::memory_order_acquire); }, kConnectTimeout)) return w;

    const std::vector<PeerInfo> known = w.node->peers();
    if (known.empty()) return w;
    w.remote  = known.front().id;
    w.session = w.endpoint->session(w.remote);
    w.ok      = true;
    return w;
}

/// connect() → on_peer_connected against the remote host, with a fresh node each
/// time so nothing is reused: a full dial, every round trip of it.
void measure_dial(TransportKind kind, const Options& o, Run& run) {
    std::vector<double> samples;
    samples.reserve(static_cast<size_t>(o.dials));

    for (int i = 0; i < o.dials; ++i) {
        Node client(remote_config(o, /*listen=*/false, kind == TransportKind::Tcp,
                                  kind == TransportKind::Udp));
        std::atomic<bool> up{false};
        client.on_peer_connected([&](const Peer&) { up.store(true, std::memory_order_release); });
        if (!client.start()) break;

        const auto t0 = Clock::now();
        client.connect(o.host, o.port);
        const bool ok = wait_for([&] { return up.load(std::memory_order_acquire); }, kConnectTimeout);
        const double ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        client.stop();
        // The first dial warms name resolution, so it is dropped — unless it is
        // the only one asked for, in which case a warm figure beats no figure.
        if (ok && (i > 0 || o.dials == 1)) samples.push_back(ms);
    }

    run.dial_median_ms = percentile(samples, 0.50);
    run.dial_p95_ms    = percentile(samples, 0.95);
}

/// Serial echo. min is the path, median is the path plus this stack, and the
/// spread between them and p99 is queueing on one side or the other.
void measure_rtt(const Options& o, Wire& w, Run& run) {
    const std::string msg(o.rtt_payload, 'p');
    std::vector<double> samples;
    samples.reserve(static_cast<size_t>(o.rtt_turns));

    for (int i = 0; i < o.rtt_turns; ++i) {
        const uint64_t before = w.session->echoes.load(std::memory_order_acquire);
        const auto     t0     = Clock::now();
        w.node->send(w.remote, "echo", ByteView(msg));
        if (!spin_for([&] { return w.session->echoes.load(std::memory_order_acquire) > before; },
                      std::chrono::milliseconds(30000)))
            break;
        const double ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        if (i >= o.rtt_turns / 10) samples.push_back(ms);   // discard the warm-up tenth
    }

    if (samples.empty()) return;
    run.rtt_min_ms    = *std::min_element(samples.begin(), samples.end());
    run.rtt_median_ms = percentile(samples, 0.50);
    run.rtt_p99_ms    = percentile(samples, 0.99);
}

/// Upload: we send, the remote counts and acks. Ack-paced, so the connection is
/// never measured while it is over its send high-water mark, and the transfer is
/// timed to the final ack — bytes that landed, not bytes that left.
void measure_upload(const Options& o, Wire& w, Run& run) {
    const std::string chunk(o.frame_bytes, 'z');
    const size_t      frames = o.bulk_bytes / o.frame_bytes;
    const uint64_t    base   = w.session->acked_bytes.load(std::memory_order_acquire);

    const auto   t0 = Clock::now();
    const double c0 = cpu_seconds();
    for (size_t i = 0; i < frames; ++i) {
        w.node->send(w.remote, "data", ByteView(chunk));
        const uint64_t sent = static_cast<uint64_t>(i + 1) * o.frame_bytes;
        if (!wait_for(
                [&] {
                    return w.session->acked_bytes.load(std::memory_order_acquire) + o.credit_bytes
                           >= base + sent;
                },
                kBulkTimeout))
            return;
    }
    const std::string flush = "flush";
    w.node->send(w.remote, "ctl", ByteView(flush));
    const uint64_t target = base + static_cast<uint64_t>(frames) * o.frame_bytes;
    if (!wait_for([&] { return w.session->acked_bytes.load(std::memory_order_acquire) >= target; },
                  kBulkTimeout))
        return;

    const double secs  = std::chrono::duration<double>(Clock::now() - t0).count();
    const double cpu   = cpu_seconds() - c0;
    const double moved = static_cast<double>(frames) * o.frame_bytes;
    run.up_mb_s      = moved / 1e6 / secs;
    run.up_cpu_s_gb  = cpu / (moved / 1e9);
}

/// Download: the remote sends, paced by our acks. Asymmetric links are the rule
/// rather than the exception, so this is not the upload row read backwards.
void measure_download(const Options& o, Wire& w, Run& run) {
    const size_t   frames = o.bulk_bytes / o.frame_bytes;
    const uint64_t total  = static_cast<uint64_t>(frames) * o.frame_bytes;
    const uint64_t base   = w.session->in_bytes.load(std::memory_order_acquire);

    char cmd[96];
    std::snprintf(cmd, sizeof(cmd), "push %llu %llu %llu",
                  static_cast<unsigned long long>(total),
                  static_cast<unsigned long long>(o.frame_bytes),
                  static_cast<unsigned long long>(o.credit_bytes));
    const std::string request(cmd);

    const auto   t0 = Clock::now();
    const double c0 = cpu_seconds();
    w.node->send(w.remote, "ctl", ByteView(request));
    if (!wait_for([&] { return w.session->in_bytes.load(std::memory_order_acquire) >= base + total; },
                  kBulkTimeout))
        return;

    const double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    const double cpu  = cpu_seconds() - c0;
    run.down_mb_s     = static_cast<double>(total) / 1e6 / secs;
    run.down_cpu_s_gb = cpu / (static_cast<double>(total) / 1e9);
}

/// Many small frames, paced by messages rather than bytes: per-message cost over
/// a path where a per-packet round trip is not free.
void measure_small(const Options& o, Wire& w, Run& run) {
    const std::string msg(o.small_bytes, 'm');
    const uint64_t    base = w.session->acked_msgs.load(std::memory_order_acquire);

    const auto t0 = Clock::now();
    for (int i = 0; i < o.small_count; ++i) {
        w.node->send(w.remote, "data", ByteView(msg));
        const uint64_t sent = static_cast<uint64_t>(i) + 1;
        if (!wait_for(
                [&] {
                    return w.session->acked_msgs.load(std::memory_order_acquire) +
                               static_cast<uint64_t>(o.small_credit) >= base + sent;
                },
                kBulkTimeout))
            return;
    }
    const std::string flush = "flush";
    w.node->send(w.remote, "ctl", ByteView(flush));
    const uint64_t target = base + static_cast<uint64_t>(o.small_count);
    if (!wait_for([&] { return w.session->acked_msgs.load(std::memory_order_acquire) >= target; },
                  kBulkTimeout))
        return;

    const double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    run.small_msgs_s  = o.small_count / secs;
}

/// Video as live messages: 30 frames a second at --live-mbps, a keyframe five
/// times a frame's size every two seconds, each frame a live message of
/// --live-ms (send_video). The responder echoes every frame that arrives, so the
/// round trip is measured on one clock: sent → delivered whole → echo back.
///
/// With --live-duplex the responder sends the same video back over the same
/// seconds — a call rather than a broadcast, each way's acknowledgements waiting
/// behind the other way's frames — measures its own the same way, from our
/// echoes, and reports it at the end.
void measure_live(const Options& o, Wire& w, Run& run) {
    if (o.live_secs <= 0) return;
    {
        std::lock_guard<std::mutex> lock(w.session->live_mutex);
        w.session->live_rtts.clear();
        w.session->live_report.clear();
    }
    if (o.live_duplex) {
        char cmd[96];
        std::snprintf(cmd, sizeof(cmd), "live %d %g %d %d", o.live_secs, o.live_mbps, o.live_ms,
                      o.live_adapt ? 1 : 0);
        w.node->send(w.remote, "ctl", ByteView(std::string(cmd)));
    }
    const auto      before = w.node->path_stats(w.remote);
    const VideoSent sent   = send_video(*w.node, w.remote, o.live_secs, o.live_mbps, o.live_ms, o.live_adapt,
                                        w.session->alive);
    // Long enough for the last frame's lifetime, its echo, and a sample of the path.
    std::this_thread::sleep_for(std::chrono::milliseconds(o.live_ms) + 1s);
    run.live = live_figures(*w.node, w.remote, *w.session, sent, o.live_secs, before);
    if (!o.live_duplex) return;

    // The far end's video started a one-way trip after ours and ends as late; its
    // report follows its own last echo.
    std::string report;
    wait_for([&] {
        std::lock_guard<std::mutex> lock(w.session->live_mutex);
        report = w.session->live_report;
        return !report.empty();
    }, 5s);
    LiveFigures& b = run.back;
    run.back_reported = std::sscanf(report.c_str(), "live-report %lf %lf %lf %lf %lf %lf %lf", &b.delivered,
                                    &b.expired, &b.repair, &b.rtt_median_ms, &b.rtt_p99_ms, &b.mbps,
                                    &b.full_s) == 7;
}

Run measure_wire(TransportKind kind, const Options& o) {
    Run run;
    run.attempted = true;

    std::printf("  %s: dialing %s:%u ...\n", wire(kind), o.host.c_str(),
                static_cast<unsigned>(o.port));
    Wire w = open_wire(kind, o);
    if (!w.ok) {
        run.failure = "no connection";
        return run;
    }
    run.connected = true;
    run.remote_id = w.remote.short_hex();

    std::printf("  %s: connected to %s — rtt ...", wire(kind), run.remote_id.c_str());
    std::fflush(stdout);
    measure_rtt(o, w, run);
    // A source that sizes itself to the estimate is measured on a connection
    // nothing has filled yet: after the bulk phases the estimate is the path's.
    // So is a feed of fixed rate with --live-fresh: one joining a path its
    // controller has yet to find.
    if ((o.live_adapt || o.live_fresh) && o.live_secs > 0) {
        std::printf(" live ...");
        std::fflush(stdout);
        measure_live(o, w, run);
    }
    std::printf(" upload ...");
    std::fflush(stdout);
    measure_upload(o, w, run);
    std::printf(" download ...");
    std::fflush(stdout);
    measure_download(o, w, run);
    std::printf(" small ...");
    std::fflush(stdout);
    measure_small(o, w, run);
    if (o.live_secs > 0 && !o.live_adapt && !o.live_fresh) {
        std::printf(" live ...");
        std::fflush(stdout);
        measure_live(o, w, run);
    }
    std::printf(" dial ...");
    std::fflush(stdout);

    // Dials last: each one is a fresh node, and doing them while the measured
    // connection is idle keeps them off the path of everything above.
    measure_dial(kind, o, run);
    std::printf(" done\n");
    return run;
}

/// The two-column comparison needs both wires. A run that measured only one
/// (--transport tcp, or a path where the other never came up) prints the same
/// rows in one column rather than a column of zeros next to a verdict that
/// cannot be computed.
struct Table {
    bool tcp = false;
    bool udp = false;

    bool both() const { return tcp && udp; }

    void head(const char* title) const {
        if (both()) { header(title); return; }
        std::printf("\n%s%s%s\n", col("\x1b[1m"), title, col("\x1b[0m"));
        std::printf("  %-34s %10s   %-6s\n", "", tcp ? "TCP" : "UDP", "unit");
        std::printf("  %-34s %10s   %-6s\n", "----------------------------------",
                    "----------", "------");
    }

    void line(const char* label, double t, double u, const char* unit, bool lower_is_better,
              const char* fmt = "%8.2f") const {
        if (both()) { row(label, t, u, unit, lower_is_better, fmt); return; }
        char value[64];
        std::snprintf(value, sizeof(value), fmt, tcp ? t : u);
        std::printf("  %-34s %10s   %-6s\n", label, value, unit);
    }
};

int connect_and_measure(const Options& o) {
    std::printf("%slibrats transport suite — a real path, not loopback%s\n",
                col("\x1b[1m"), col("\x1b[0m"));
    std::printf("responder %s:%u, protocol %s\n", o.host.c_str(), static_cast<unsigned>(o.port),
                o.protocol.c_str());
    std::printf("CPU figures cover THIS end only — one process is one node here\n\n");

    Run tcp, udp;
    if (o.tcp) tcp = measure_wire(TransportKind::Tcp, o);
    if (o.udp) udp = measure_wire(TransportKind::Udp, o);

    for (const auto* r : {&tcp, &udp}) {
        if (r->attempted && !r->connected)
            std::printf("\n  %s%s over %s — is the responder up, is the port reachable over\n"
                        "  this wire, and does --protocol match on both sides?%s\n",
                        col("\x1b[33m"), r->failure.c_str(), (r == &tcp) ? "TCP" : "UDP",
                        col("\x1b[0m"));
    }
    if (!tcp.connected && !udp.connected) return 1;

    const Table table{tcp.connected, udp.connected};

    table.head("dial — connect() to established peer, over the real path");
    table.line("median", tcp.dial_median_ms, udp.dial_median_ms, "ms", true);
    table.line("p95",    tcp.dial_p95_ms,    udp.dial_p95_ms,    "ms", true);
    // (round trips now, not node setup: TCP pays connect + Noise_XX, the datagram
    // side Noise_XX alone — its Initial is the first Noise message, so a dial here
    // should be one RTT shorter than TCP's.)

    table.head("rtt — serial request/response");
    table.line("min",    tcp.rtt_min_ms,    udp.rtt_min_ms,    "ms", true, "%8.3f");
    table.line("median", tcp.rtt_median_ms, udp.rtt_median_ms, "ms", true, "%8.3f");
    table.line("p99",    tcp.rtt_p99_ms,    udp.rtt_p99_ms,    "ms", true, "%8.3f");
    // (min is the path itself; median-minus-min is what this stack adds; a p99 that
    // jumps ~20 ms above the median is UdpConnection::kDelayedAck on the critical path.)

    table.head("bulk — one way, ack-paced");
    table.line("upload   (we send)",   tcp.up_mb_s,       udp.up_mb_s,       "MB/s", false);
    table.line("download (we recv)",   tcp.down_mb_s,     udp.down_mb_s,     "MB/s", false);
    table.line("CPU per GB, upload",   tcp.up_cpu_s_gb,   udp.up_cpu_s_gb,   "s/GB", true);
    table.line("CPU per GB, download", tcp.down_cpu_s_gb, udp.down_cpu_s_gb, "s/GB", true);
    // (both directions are measured because real links are asymmetric. Throughput
    // converges when the path, not the stack, is the bottleneck — raise --bulk-mb
    // until it stops changing before reading the two wires against each other.
    // The upload figure is timed to the final ack, so it includes one closing round
    // trip: the larger the transfer, the smaller that share. On a very fast path
    // both wires carry one extra artifact — the ack stream is small messages, and
    // every frame currently costs its own write (see the note above bench_small),
    // so a narrow credit window paces the sender late. --credit-kb is the runway
    // that absorbs it, and on any link slow enough for its bandwidth-delay product
    // to fit inside the credit window it does not arise at all.)

    table.head("small — many small frames, message-paced");
    table.line("messages", tcp.small_msgs_s, udp.small_msgs_s, "msg/s", false, "%10.0f");
    // (as on loopback, read this next to rtt. Both wires write a reactor turn's
    // frames in one go (StreamTransport); the datagram side also packs frames
    // into shared datagrams. See the note above bench_small().)

    if (o.live_secs > 0) {
        char title[160];
        if (o.live_adapt)
            std::snprintf(title, sizeof(title),
                          "live — %d s of 30 fps video sized to the estimate, up to %.1f Mbit/s, %d ms lifetime%s",
                          o.live_secs, o.live_mbps, o.live_ms, o.live_duplex ? ", both ways" : "");
        else
            std::snprintf(title, sizeof(title), "live — %d s of 30 fps video at %.1f Mbit/s, %d ms lifetime%s",
                          o.live_secs, o.live_mbps, o.live_ms, o.live_duplex ? ", both ways" : "");
        table.head(title);
        // One block per direction: ours, then — with --live-duplex — the responder's.
        const auto block = [&](const char* prefix, const LiveFigures& t, const LiveFigures& u) {
            const auto label = [&](const char* name) { return std::string(prefix) + name; };
            table.line(label("frames delivered").c_str(),         t.delivered,     u.delivered,     "%", false, "%8.1f");
            table.line(label("given up by the sender").c_str(),   t.expired,       u.expired,       "%", true,  "%8.1f");
            table.line(label("repair symbols sent").c_str(),      t.repair,        u.repair,        "%", true,  "%8.1f");
            table.line(label("frame round trip, median").c_str(), t.rtt_median_ms, u.rtt_median_ms, "ms", true);
            table.line(label("frame round trip, p99").c_str(),    t.rtt_p99_ms,    u.rtt_p99_ms,    "ms", true);
            if (o.live_adapt) {
                table.line(label("video sent, mean").c_str(),   t.mbps,   u.mbps,   "Mbit/s", false);
                table.line(label("at full rate after").c_str(), t.full_s, u.full_s, "s",      true, "%8.1f");
            }
        };
        block("", tcp.live, udp.live);
        if (o.live_duplex) block("back: ", tcp.back, udp.back);
        // (each frame is a live message: repaired while it can still arrive in time,
        // dropped whole once it cannot. The round trip is sent -> delivered whole ->
        // echoed back, so it is the frame's delivery plus one small message the other
        // way; read it against rtt min. A frame that arrived but whose echo was lost
        // with the connection does not count. "Given up" is the sender's view: a
        // frame whose deadline came with a piece of it unacknowledged and taken for
        // lost — its acknowledgement late, or a loss that was none — may have arrived
        // all the same, so the two rows can add up past 100%. Over TCP nothing
        // already in the socket can be dropped, so there a loss delays the frames
        // behind it instead. Repair symbols are the forward error correction a
        // lossy datagram path gets, as a share of the video.)
        if (o.live_adapt)
            std::printf("  (--live-adapt: the video ran first, on the fresh connection, at 90%% of\n"
                        "   the estimate from 1 Mbit/s up to --live-mbps. \"At full rate after\" is\n"
                        "   when it first got there, -1 if it never did.)\n");
        else if (o.live_fresh)
            std::printf("  (--live-fresh: the video ran first, on the fresh connection, at its\n"
                        "   full rate from the first frame: a feed joining a path its congestion\n"
                        "   controller has yet to find.)\n");
        if (o.live_duplex)
            std::printf("  (--live-duplex: the responder sent the same video back over the same\n"
                        "   seconds — a call, not a broadcast: each way's acknowledgements wait\n"
                        "   behind the other way's frames. The \"back\" rows are its frames, measured\n"
                        "   by it from our echoes the same way and reported at the end.)\n");
        if (o.live_duplex && ((tcp.connected && !tcp.back_reported) || (udp.connected && !udp.back_reported)))
            std::printf("  %s(no report of the video back on %s — a responder from before --live-duplex\n"
                        "   sends none, and its \"back\" rows are zeros.)%s\n",
                        col("\x1b[33m"),
                        (tcp.connected && !tcp.back_reported) && (udp.connected && !udp.back_reported)
                            ? "either wire" : (tcp.connected && !tcp.back_reported) ? "TCP" : "UDP",
                        col("\x1b[0m"));
    }

    std::printf("\nconfiguration: bulk %.0f MiB in %.0f KiB frames, %.0f KiB credit; "
                "rtt %d x %zu B; small %d x %zu B, %d in flight; %d dials\n",
                o.bulk_bytes / (1024.0 * 1024.0), o.frame_bytes / 1024.0,
                o.credit_bytes / 1024.0, o.rtt_turns, o.rtt_payload, o.small_count,
                o.small_bytes, o.small_credit, o.dials);
    std::printf("note: unlike the loopback suite this path has loss, reordering and a real MTU,\n"
                "so congestion control, the RTO and the selective-ack repair path are all in\n"
                "play — these are the numbers the UDP figures on loopback are a floor for.\n");
    return 0;
}

// ── Command line ────────────────────────────────────────────────────────────

void usage() {
    std::printf(
        "librats transport benchmark\n"
        "\n"
        "  bench_transport                     two nodes on loopback (default)\n"
        "  bench_transport --serve             stay up as the remote end of a real-path run\n"
        "  bench_transport --connect HOST[:PORT]  measure against a --serve on another host\n"
        "\n"
        "options\n"
        "  --port N          listen port for --serve, or target port (default 9977)\n"
        "  --bind ADDR       interface to bind (default: dual-stack wildcard)\n"
        "  --transport WIRE  tcp | udp | both   (default both)\n"
        "  --cc ALGO         bbr | reno         congestion control of UDP streams (default bbr)\n"
        "  --no-offload      UDP without segmentation offload (UDP_SEGMENT/GRO, USO/URO)\n"
        "  --protocol NAME   must match on both ends (default bench-transport/1)\n"
        "  --bulk-mb N       bytes per bulk direction, MiB      (default 16)\n"
        "  --frame-kb N      bulk frame size, KiB               (default 16)\n"
        "  --credit-kb N     unacked bytes allowed in flight    (default 4096)\n"
        "  --rtt N           serial request/response turns      (default 200)\n"
        "  --rtt-bytes N     rtt payload size                   (default 64)\n"
        "  --small N         small messages                     (default 20000)\n"
        "  --small-bytes N   small message size                 (default 256)\n"
        "  --small-credit N  small messages in flight           (default 512)\n"
        "  --dials N         dial samples                       (default 8)\n"
        "  --live-s N        seconds of live video, 0 to skip   (default 10)\n"
        "  --live-mbps N     its rate, Mbit/s                   (default 4)\n"
        "  --live-ms N       each frame's lifetime, ms          (default 150)\n"
        "  --live-adapt      size the video to the estimate, from 1 Mbit/s, on the\n"
        "                    fresh connection (before the bulk phases)\n"
        "  --live-fresh      the fixed-rate video on the fresh connection instead,\n"
        "                    at its full rate from the first frame\n"
        "  --live-duplex     the responder sends the same video back meanwhile: a call\n"
        "  -h, --help        this text\n"
        "\n"
        "both ends must run the same --protocol; the responder must be reachable on\n"
        "the port over every wire that is measured.\n");
}

/// Split "host:port" / "[v6]:port" / "host". Leaves the port alone when absent,
/// so --port still applies.
void split_target(const std::string& text, Options& o) {
    if (!text.empty() && text.front() == '[') {
        const size_t close = text.find(']');
        if (close != std::string::npos) {
            o.host = text.substr(1, close - 1);
            if (close + 1 < text.size() && text[close + 1] == ':')
                o.port = static_cast<uint16_t>(std::strtoul(text.c_str() + close + 2, nullptr, 10));
            return;
        }
    }
    const size_t colon = text.rfind(':');
    // A bare IPv6 literal has several colons and no port.
    if (colon != std::string::npos && text.find(':') == colon) {
        o.host = text.substr(0, colon);
        o.port = static_cast<uint16_t>(std::strtoul(text.c_str() + colon + 1, nullptr, 10));
        return;
    }
    o.host = text;
}

/// Returns false if the arguments are unusable (message already printed).
bool parse_args(int argc, char** argv, Options& o) {
    const auto value = [&](int& i) -> const char* {
        if (i + 1 >= argc) {
            std::fprintf(stderr, "bench_transport: %s needs a value\n", argv[i]);
            return nullptr;
        }
        return argv[++i];
    };
    const auto number = [&](int& i, size_t& into, size_t scale) {
        const char* v = value(i);
        if (!v) return false;
        into = static_cast<size_t>(std::strtoull(v, nullptr, 10)) * scale;
        return true;
    };

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        size_t n = 0;
        if (arg == "-h" || arg == "--help") { o.help = true; return true; }
        else if (arg == "--serve") o.role = Options::Role::Serve;
        else if (arg == "--connect") {
            const char* v = value(i);
            if (!v) return false;
            o.role = Options::Role::Connect;
            split_target(v, o);
        }
        else if (arg == "--port")   { if (!number(i, n, 1)) return false; o.port = static_cast<uint16_t>(n); }
        else if (arg == "--bind")   { const char* v = value(i); if (!v) return false; o.bind = v; }
        else if (arg == "--protocol") { const char* v = value(i); if (!v) return false; o.protocol = v; }
        else if (arg == "--transport") {
            const char* v = value(i);
            if (!v) return false;
            const std::string wire_name = v;
            o.tcp = (wire_name == "tcp" || wire_name == "both");
            o.udp = (wire_name == "udp" || wire_name == "both");
            if (!o.tcp && !o.udp) {
                std::fprintf(stderr, "bench_transport: --transport takes tcp, udp or both\n");
                return false;
            }
        }
        else if (arg == "--cc") {
            const char* v = value(i);
            if (!v) return false;
            const std::string name = v;
            if (name == "bbr")       g_cc = CongestionAlgorithm::Bbr;
            else if (name == "reno") g_cc = CongestionAlgorithm::Reno;
            else {
                std::fprintf(stderr, "bench_transport: --cc takes bbr or reno\n");
                return false;
            }
        }
        else if (arg == "--no-offload")   { g_offload = false; }
        else if (arg == "--bulk-mb")      { if (!number(i, o.bulk_bytes, 1024 * 1024)) return false; }
        else if (arg == "--frame-kb")     { if (!number(i, o.frame_bytes, 1024)) return false; }
        else if (arg == "--credit-kb")    { if (!number(i, o.credit_bytes, 1024)) return false; }
        else if (arg == "--rtt")          { if (!number(i, n, 1)) return false; o.rtt_turns = static_cast<int>(n); }
        else if (arg == "--rtt-bytes")    { if (!number(i, o.rtt_payload, 1)) return false; }
        else if (arg == "--small")        { if (!number(i, n, 1)) return false; o.small_count = static_cast<int>(n); }
        else if (arg == "--small-bytes")  { if (!number(i, o.small_bytes, 1)) return false; }
        else if (arg == "--small-credit") { if (!number(i, n, 1)) return false; o.small_credit = static_cast<int>(n); }
        else if (arg == "--dials")        { if (!number(i, n, 1)) return false; o.dials = static_cast<int>(n); }
        else if (arg == "--live-s")       { if (!number(i, n, 1)) return false; o.live_secs = static_cast<int>(n); }
        else if (arg == "--live-mbps")    { if (!number(i, n, 1)) return false; o.live_mbps = static_cast<double>(n); }
        else if (arg == "--live-ms")      { if (!number(i, n, 1)) return false; o.live_ms = static_cast<int>(n); }
        else if (arg == "--live-adapt")   { o.live_adapt = true; }
        else if (arg == "--live-fresh")   { o.live_fresh = true; }
        else if (arg == "--live-duplex")  { o.live_duplex = true; }
        else {
            std::fprintf(stderr, "bench_transport: unknown option '%s' (try --help)\n", arg.c_str());
            return false;
        }
    }

    if (o.role == Options::Role::Connect && o.host.empty()) {
        std::fprintf(stderr, "bench_transport: --connect needs a host\n");
        return false;
    }
    if (o.frame_bytes == 0 || o.frame_bytes > o.bulk_bytes) {
        std::fprintf(stderr, "bench_transport: --frame-kb must be non-zero and no larger than --bulk-mb\n");
        return false;
    }
    return true;
}

} // namespace remote

} // namespace

// ── Main ────────────────────────────────────────────────────────────────────

/// The loopback suite: both ends in this process, the controlled A/B. Unchanged
/// by the remote mode below it — `bench_transport` with no arguments still runs
/// exactly this and nothing else.
// ── Records ─────────────────────────────────────────────────────────────────
//
// The loopback suite also writes benchmark records, so a change to the
// transport, the reactor or the dialer can be compared with the build before
// it. Live sockets are noisy: ask for several rounds (--benchmark_repetitions,
// default 1 — the whole suite runs once per round) and compare medians.
// Every record's time is "lower is better"; the figure the console shows the
// other way round (MB/s, msg/s) is a counter beside it.
//
//   dial<tcp|udp>           median connect → established        counter p95_ns
//   rtt<tcp|udp>            median request/response, 64 B         counter p99_ns
//   bulk<tcp|udp>           ns per MiB, 64 MiB one way            counters mb_per_s, cpu_s_per_gb
//   small<tcp|udp>          ns per 256 B message                  counter cpu_us_per_msg
//   idle<tcp|udp>           CPU ns per second, 32 idle peers      counter bytes_per_peer
//   burst<tcp|udp>          no time; counter survived_bytes (0 = never dropped)
//   fallback/cold, /warm    dial of a TCP-only peer, UDP preferred

const char* const kRecordNames[] = {
    "dial<tcp>",  "dial<udp>",  "rtt<tcp>",   "rtt<udp>",   "bulk<tcp>",     "bulk<udp>",
    "small<tcp>", "small<udp>", "idle<tcp>",  "idle<udp>",  "burst<tcp>",    "burst<udp>",
    "fallback/cold", "fallback/warm",
};

struct Records {
    std::unordered_map<std::string, bench::Result> by_name;
    std::unordered_map<std::string, bool>          wanted;

    void claim_all() {
        for (const char* n : kRecordNames) wanted[n] = bench::claim(n);
    }
    bench::Result& at(const std::string& name) {
        bench::Result& r = by_name[name];
        if (r.name.empty()) {
            r.name  = name;
            r.label = name;
            r.iters = 1;
        }
        return r;
    }
    /// One round's value of a record: its time (ns) and any counters beside it.
    void note(const std::string& name, double ns,
              std::initializer_list<std::pair<const char*, double>> counters = {}) {
        bench::Result& r = at(name);
        r.round_ns.push_back(ns);
        for (const auto& [cname, v] : counters) {
            auto it = std::find_if(r.counters.begin(), r.counters.end(),
                                   [&](const bench::Counter& c) { return c.name == cname; });
            if (it == r.counters.end()) {
                r.counters.push_back(bench::Counter{cname, bench::Unit::Count, {}});
                it = r.counters.end() - 1;
            }
            it->values.push_back(v);
        }
    }
    void submit_all() {
        for (const char* n : kRecordNames) {
            auto it = by_name.find(n);
            if (it != by_name.end() && wanted[n]) bench::submit(it->second);
        }
    }
};

Records g_records;

const char* key(TransportKind k) { return k == TransportKind::Udp ? "udp" : "tcp"; }

int run_loopback_round() {

    // ── dial ────────────────────────────────────────────────────────────────
    {
        constexpr int kDials = 25;
        const auto tcp = bench_dial(TransportKind::Tcp, kDials);
        const auto udp = bench_dial(TransportKind::Udp, kDials);
        header("dial — connect() to established peer (25 dials)");
        row("median", tcp.median_ms, udp.median_ms, "ms", true);
        row("p95",    tcp.p95_ms,    udp.p95_ms,    "ms", true);
        for (auto [k, r] : {std::pair{TransportKind::Tcp, tcp}, std::pair{TransportKind::Udp, udp}})
            g_records.note(std::string("dial<") + key(k) + ">", r.median_ms * 1e6, {{"p95_ns", r.p95_ms * 1e6}});
        // (TCP spends a round trip on its three-way handshake before Noise_XX; the
        // datagram dial's Initial already is the first Noise message, so on a real
        // path UDP is one round trip ahead. Loopback hides it under node setup.)
    }

    // ── rtt ─────────────────────────────────────────────────────────────────
    {
        constexpr int    kIters   = 3000;
        constexpr size_t kPayload = 64;
        const auto tcp = bench_rtt(TransportKind::Tcp, kIters, kPayload);
        const auto udp = bench_rtt(TransportKind::Udp, kIters, kPayload);
        header("rtt — serial request/response, 64 B (3000 turns)");
        row("median", tcp.median_us, udp.median_us, "us", true);
        row("p99",    tcp.p99_us,    udp.p99_us,    "us", true);
        for (auto [k, r] : {std::pair{TransportKind::Tcp, tcp}, std::pair{TransportKind::Udp, udp}})
            g_records.note(std::string("rtt<") + key(k) + ">", r.median_us * 1e3, {{"p99_ns", r.p99_us * 1e3}});
        // (a p99 anywhere near 20000 us would mean UdpConnection::kDelayedAck has landed
        // on the critical path; a ping-pong is the shape most likely to put it there.)
    }

    // ── bulk ────────────────────────────────────────────────────────────────
    {
        constexpr size_t kTotal  = 64u * 1024 * 1024;
        constexpr size_t kFrame  = 16u * 1024;
        constexpr size_t kCredit = 2u * 1024 * 1024;   // safe for both wires
        const auto tcp = bench_bulk(TransportKind::Tcp, kTotal, kFrame, kCredit);
        const auto udp = bench_bulk(TransportKind::Udp, kTotal, kFrame, kCredit);
        header("bulk — 64 MiB one way, 16 KiB frames, 2 MiB credit");
        row("throughput",  tcp.mb_per_s,     udp.mb_per_s,     "MB/s", false);
        row("CPU per GB",  tcp.cpu_s_per_gb, udp.cpu_s_per_gb, "s/GB", true);
        for (auto [k, r] : {std::pair{TransportKind::Tcp, tcp}, std::pair{TransportKind::Udp, udp}})
            g_records.note(std::string("bulk<") + key(k) + ">",
                           r.mb_per_s > 0 ? 1e9 / r.mb_per_s * (1024.0 * 1024.0 / 1e6) : 0.0,
                           {{"mb_per_s", r.mb_per_s}, {"cpu_s_per_gb", r.cpu_s_per_gb}});
        // (throughput on loopback flatters user space — there is no kernel TCP work
        // to skip. CPU per gigabyte is the figure that survives a real network.)
    }

    // ── small ───────────────────────────────────────────────────────────────
    {
        constexpr int    kCount  = 200000;
        constexpr size_t kSize   = 256;
        constexpr int    kCredit = 512;
        const auto tcp = bench_small(TransportKind::Tcp, kCount, kSize, kCredit);
        const auto udp = bench_small(TransportKind::Udp, kCount, kSize, kCredit);
        header("small — 200k x 256 B, 512 messages in flight");
        row("messages",   tcp.msgs_per_s,     udp.msgs_per_s,     "msg/s", false, "%10.0f");
        row("CPU per msg", tcp.cpu_us_per_msg, udp.cpu_us_per_msg, "us",   true, "%8.3f");
        for (auto [k, r] : {std::pair{TransportKind::Tcp, tcp}, std::pair{TransportKind::Udp, udp}})
            g_records.note(std::string("small<") + key(k) + ">", r.msgs_per_s > 0 ? 1e9 / r.msgs_per_s : 0.0,
                           {{"cpu_us_per_msg", r.cpu_us_per_msg}});
        // (a turn's frames leave in one write on both wires (StreamTransport), which
        // is what lets TCP run with Nagle off; the datagram side also packs frames
        // into shared datagrams and batches those per syscall. See the note above
        // bench_small() for how the two got here.)
    }

    // ── idle ────────────────────────────────────────────────────────────────
    {
        constexpr int kPeers = 32;
        const auto tcp = bench_idle(TransportKind::Tcp, kPeers, 3000ms);
        const auto udp = bench_idle(TransportKind::Udp, kPeers, 3000ms);
        header("idle — 32 connected peers, no traffic, 3 s");
        row("CPU",             tcp.cpu_percent_core, udp.cpu_percent_core, "% core", true);
        row("resident / peer", tcp.bytes_per_peer / 1024.0, udp.bytes_per_peer / 1024.0,
            "KiB", true);
        for (auto [k, r] : {std::pair{TransportKind::Tcp, tcp}, std::pair{TransportKind::Udp, udp}})
            g_records.note(std::string("idle<") + key(k) + ">", r.cpu_percent_core * 1e7,  // % of a core → ns/s
                           {{"bytes_per_peer", r.bytes_per_peer}});
        // (the datagram side schedules each connection at its own next deadline
        // (UdpConnection::next_deadline), so an idle one asks to be woken once
        // per keep-alive rather than every 20 ms. What is left here is the
        // reactor's own Reactor::kMaxPollMs = 50 ms idle poll cap, which both
        // transports pay. Each peer is a whole Node, so 'resident / peer'
        // covers both ends.)
    }

    // ── burst ───────────────────────────────────────────────────────────────
    {
        constexpr size_t kFrame = 64u * 1024;
        constexpr size_t kCap   = 512u * 1024 * 1024;
        const double tcp = bench_burst(TransportKind::Tcp, kFrame, kCap);
        const double udp = bench_burst(TransportKind::Udp, kFrame, kCap);
        header("burst — unpaced offer until SlowConsumer (cap 512 MiB)");
        row("survived", tcp / (1024.0 * 1024.0), udp / (1024.0 * 1024.0), "MiB", false, "%8.1f");
        g_records.note("burst<tcp>", 0.0, {{"survived_bytes", tcp}});
        g_records.note("burst<udp>", 0.0, {{"survived_bytes", udp}});
        // (0.0 = never dropped inside the cap. This application ignores send()'s
        // answer and on_peer_writable; one that heeds them is never dropped.)
    }

    // ── fallback ────────────────────────────────────────────────────────────
    {
        const auto fb = bench_fallback(/*fallback_ms=*/1200);
        std::printf("\n%sfallback — dialing a TCP-only peer with UDP preferred%s\n",
                    col("\x1b[1m"), col("\x1b[0m"));
        std::printf("  configured transport_fallback_ms   %8u ms\n", fb.configured_ms);
        std::printf("  cold dial  (address never tried)   %8.1f ms\n", fb.cold_ms);
        std::printf("  re-dial    (same address, met it)  %8.1f ms\n", fb.warm_ms);
        g_records.note("fallback/cold", fb.cold_ms * 1e6);
        g_records.note("fallback/warm", fb.warm_ms * 1e6);
        // (identify already told this node the peer is TCP-only, and Dialer::remember
        // keeps that by address, so it outlives the disconnect. The re-dial should
        // therefore start on TCP and never reach the fallback timer; a figure back up
        // at the cold one means that knowledge stopped reaching the dial.)
    }

    // note: loopback has no loss, no reordering and a near-zero RTT, so congestion
    // control, retransmission and the selective-ack path are all measured at their
    // cheapest. Every UDP figure above is a floor on cost, not a ceiling.
    // for the ceiling, run the same experiments over a real path:
    // there: ./bench_transport --serve      here: ./bench_transport --connect HOST:PORT
    return 0;
}

int run_loopback_suite() {
    bench::banner("Transport — the same encrypted protocol over two wires",
                  "two real Nodes on 127.0.0.1, Noise_XX, one reactor thread each; CPU is whole-process "
                  "(sender and receiver); loopback figures are a floor on cost, --connect for a real path");
    const int rounds = (std::max)(1, bench::detail::state().repetitions);
    for (int r = 0; r < rounds; ++r) {
        if (rounds > 1) std::printf("\n%sround %d of %d%s\n", col("\x1b[1m"), r + 1, rounds, col("\x1b[0m"));
        if (const int rc = run_loopback_round(); rc != 0) return rc;
    }
    g_records.submit_all();
    return 0;
}

int main(int argc, char** argv) {
    // Live sockets and a minute of wall time per round: the records it writes
    // (loopback mode only; see Records above) are for comparing builds over
    // several rounds, not for reading one run on its own.
    bench::init(argc, argv);
    g_records.claim_all();
    if (bench::listing()) return 0;
    g_color = bench::color();

    // Library errors only, on stderr: at INFO it logs a line per socket and connection.
    degitx::log::add_sink(degitx::log::console_sink());
    static_cast<void>(degitx::log::set_levels("error")); // a bare level is always valid
    // --serve prints and then blocks for as long as the run takes; fully-buffered
    // stdout (which is what a redirect to a file gets) would hold all of it until
    // the process ends, including the port line the other side needs.
#if defined(_WIN32)
    // The Windows CRT has no line buffering (_IOLBF means full buffering there)
    // and treats a size below 2 as an invalid parameter, which fail-fasts the
    // process before it prints anything. Unbuffered is what line-buffered meant.
    std::setvbuf(stdout, nullptr, _IONBF, 0);
#else
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
#endif

    remote::Options options;
    if (!remote::parse_args(argc, argv, options)) return 1;
    if (options.help) { remote::usage(); return 0; }

    switch (options.role) {
        case remote::Options::Role::Serve:   return remote::serve(options);
        case remote::Options::Role::Connect: return remote::connect_and_measure(options);
        case remote::Options::Role::Loopback:
        default:                             return run_loopback_suite();
    }
}
