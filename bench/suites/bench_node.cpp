// bench_node — what a Node costs while it does nothing.
//
// Every other suite measures work: bytes moved, messages parsed, packets paced.
// This one measures the opposite — a node that is up, has nothing to do, and
// should therefore cost (almost) nothing: how many threads it keeps, how often
// they wake, how much CPU the waking burns, how long start() and stop() take.
// Those are the figures a phone's battery, a laptop's fan and a test suite's
// wall-clock feel, and the ones a threading change moves first.
//
// Two nodes, each built fresh for every round:
//
//   bare  — a Node and nothing else: transport, identify, the reactor.
//   full  — every subsystem the library has, wired the way src/main.cpp wires
//           them, minus anything that talks to machines outside this host:
//           DHT bootstraps to a closed local port and asks no STUN server,
//           Rendezvous keeps a server on a closed local port, port mapping
//           (UPnP / NAT-PMP would change the router) is left out unless
//           --port-mapping is given. mDNS is in: it multicasts on the LAN.
//
// Records, each `<variant>` being bare or full:
//
//   idle<variant>   time = CPU nanoseconds burned per second of idling (lower is
//                   better); counters `thread_count`, `wakeups_per_s` (context
//                   switches of the whole process per second — the main thread
//                   sleeping through the window adds ~0), `rss` (resident bytes),
//                   and on Windows `cycles_per_s` (exact, where the CPU time
//                   itself only advances in 15.6 ms ticks)
//   start<variant>  time = Node::start() wall time
//   stop<variant>   time = Node::stop() wall time
//
// `--idle=<s>` sets the idle window (default 5 s), `--settle=<s>` the wait
// between start() and the window (default 2 s; start-up chatter is not idling).

#include "framework/bench.h"

#include "librats/node/node.h"
#include "librats/subsystems/dht_discovery.h"
#include "librats/subsystems/file_transfer.h"
#include "librats/subsystems/hole_punch.h"
#include "librats/subsystems/mdns_discovery.h"
#include "librats/subsystems/message_json.h"
#include "librats/subsystems/peer_exchange.h"
#include "librats/subsystems/ping_service.h"
#include "librats/subsystems/port_mapping_service.h"
#include "librats/subsystems/pubsub.h"
#include "librats/subsystems/reconnection.h"
#include "librats/subsystems/relay.h"
#include "librats/subsystems/rendezvous.h"
#ifdef RATS_BITTORRENT
    #include "librats/subsystems/bittorrent.h"
#endif
#ifdef RATS_STORAGE
    #include "librats/storage/storage.h"
#endif

#include <degitx/log/logger.hpp>
#include <degitx/log/sinks.hpp>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
    #include <windows.h>
    #include <psapi.h>
#elif defined(__APPLE__)
    #include <mach/mach.h>
    #include <sys/resource.h>
#else
    #include <dirent.h>
    #include <sys/resource.h>
    #include <unistd.h>
#endif

using namespace librats;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace {

// ── Process probes ───────────────────────────────────────────────────────────

struct Snapshot {
    double   cpu_s    = 0;  ///< user + kernel, whole process
    uint64_t switches = 0;  ///< context switches, every thread alive now
    int      threads  = 0;
    size_t   rss      = 0;
    /// Windows only: CPU cycles of the whole process. GetProcessTimes advances
    /// in 15.6 ms clock ticks, too coarse for a process that is meant to burn
    /// ~nothing over a few seconds; the cycle count is exact.
    uint64_t cycles = 0;
};

#if defined(_WIN32)

// SystemProcessInformation (class 5) is the one documented-enough way to read
// per-thread context switch counts; winternl.h declares the call but not the
// thread records, so the layouts are spelled out (stable since NT 4, x64 here).
struct SysThreadInfo {
    LARGE_INTEGER kernel_time, user_time, create_time;
    ULONG         wait_time;
    PVOID         start_address;
    HANDLE        unique_process, unique_thread;
    LONG          priority, base_priority;
    ULONG         context_switches;
    ULONG         thread_state, wait_reason;
};
struct SysProcInfo {
    ULONG         next_entry_offset;
    ULONG         number_of_threads;
    LARGE_INTEGER working_set_private_size;
    ULONG         hard_fault_count, number_of_threads_high_watermark;
    ULONGLONG     cycle_time;
    LARGE_INTEGER create_time, user_time, kernel_time;
    USHORT        image_name_length, image_name_max;
    PWSTR         image_name;
    LONG          base_priority;
    HANDLE        unique_process_id, inherited_from;
    ULONG         handle_count, session_id;
    ULONG_PTR     unique_process_key;
    SIZE_T        peak_virtual_size, virtual_size;
    ULONG         page_fault_count;
    SIZE_T        peak_working_set, working_set, quota_peak_paged, quota_paged,
                  quota_peak_nonpaged, quota_nonpaged, pagefile, peak_pagefile, private_pages;
    LARGE_INTEGER io_counts[6];
    // SysThreadInfo[number_of_threads] follows
};
static_assert(sizeof(SysProcInfo) == 0x100, "SYSTEM_PROCESS_INFORMATION layout (x64)");

using NtQuerySystemInformationFn = LONG(WINAPI*)(ULONG, PVOID, ULONG, PULONG);

Snapshot snapshot() {
    Snapshot s;
    FILETIME c, e, k, u;
    if (GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u)) {
        auto secs = [](const FILETIME& f) {
            return (static_cast<double>(f.dwHighDateTime) * 4294967296.0 + f.dwLowDateTime) * 1e-7;
        };
        s.cpu_s = secs(k) + secs(u);
    }
    ULONG64 cycles = 0;
    if (QueryProcessCycleTime(GetCurrentProcess(), &cycles)) s.cycles = cycles;
    PROCESS_MEMORY_COUNTERS pmc{};
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) s.rss = pmc.WorkingSetSize;

    static const auto query = reinterpret_cast<NtQuerySystemInformationFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    if (!query) return s;
    static std::vector<unsigned char> buf(1 << 20);
    ULONG need = 0;
    LONG  st;
    while ((st = query(5, buf.data(), static_cast<ULONG>(buf.size()), &need)) ==
           static_cast<LONG>(0xC0000004L)) {  // STATUS_INFO_LENGTH_MISMATCH
        buf.resize((std::max)(static_cast<size_t>(need), buf.size()) * 2);
    }
    if (st < 0) return s;
    const auto pid = static_cast<ULONG_PTR>(GetCurrentProcessId());
    for (size_t off = 0;;) {
        const auto* p = reinterpret_cast<const SysProcInfo*>(buf.data() + off);
        if (reinterpret_cast<ULONG_PTR>(p->unique_process_id) == pid) {
            const auto* t = reinterpret_cast<const SysThreadInfo*>(p + 1);
            s.threads = static_cast<int>(p->number_of_threads);
            for (ULONG i = 0; i < p->number_of_threads; ++i) s.switches += t[i].context_switches;
            break;
        }
        if (p->next_entry_offset == 0) break;
        off += p->next_entry_offset;
    }
    return s;
}

#elif defined(__APPLE__)

Snapshot snapshot() {
    Snapshot s;
    rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
    s.cpu_s = ru.ru_utime.tv_sec + ru.ru_utime.tv_usec * 1e-6 + ru.ru_stime.tv_sec + ru.ru_stime.tv_usec * 1e-6;

    task_events_info_data_t ev{};
    mach_msg_type_number_t  n = TASK_EVENTS_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_EVENTS_INFO, reinterpret_cast<task_info_t>(&ev), &n) == KERN_SUCCESS)
        s.switches = static_cast<uint64_t>(ev.csw);

    mach_task_basic_info_data_t bi{};
    n = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, reinterpret_cast<task_info_t>(&bi), &n) == KERN_SUCCESS)
        s.rss = bi.resident_size;

    thread_act_array_t     list = nullptr;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &list, &count) == KERN_SUCCESS) {
        s.threads = static_cast<int>(count);
        for (mach_msg_type_number_t i = 0; i < count; ++i) mach_port_deallocate(mach_task_self(), list[i]);
        vm_deallocate(mach_task_self(), reinterpret_cast<vm_address_t>(list), count * sizeof(thread_act_t));
    }
    return s;
}

#else  // Linux, Android

Snapshot snapshot() {
    Snapshot s;
    rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
    s.cpu_s = ru.ru_utime.tv_sec + ru.ru_utime.tv_usec * 1e-6 + ru.ru_stime.tv_sec + ru.ru_stime.tv_usec * 1e-6;

    if (std::FILE* f = std::fopen("/proc/self/statm", "r")) {
        unsigned long total = 0, resident = 0;
        if (std::fscanf(f, "%lu %lu", &total, &resident) == 2)
            s.rss = static_cast<size_t>(resident) * static_cast<size_t>(sysconf(_SC_PAGESIZE));
        std::fclose(f);
    }
    // getrusage's ru_nvcsw covers the calling thread only under RUSAGE_THREAD and
    // the whole process — but dead threads included — under RUSAGE_SELF; walking
    // the live tasks gives the figure the window's delta needs.
    if (DIR* d = opendir("/proc/self/task")) {
        while (dirent* e = readdir(d)) {
            if (e->d_name[0] == '.') continue;
            ++s.threads;
            const std::string path = std::string("/proc/self/task/") + e->d_name + "/status";
            std::FILE*        f    = std::fopen(path.c_str(), "r");
            if (!f) continue;
            char line[256];
            while (std::fgets(line, sizeof(line), f)) {
                unsigned long long v = 0;
                if (std::sscanf(line, "voluntary_ctxt_switches: %llu", &v) == 1 ||
                    std::sscanf(line, "nonvoluntary_ctxt_switches: %llu", &v) == 1)
                    s.switches += v;
            }
            std::fclose(f);
        }
        closedir(d);
    }
    return s;
}

#endif

// ── The nodes ────────────────────────────────────────────────────────────────

struct Options {
    double idle_s       = 5.0;
    double settle_s     = 2.0;
    bool   port_mapping = false;
};

std::filesystem::path scratch_dir() {
    auto dir = std::filesystem::temp_directory_path() / "librats_bench_node";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return dir;
}

std::unique_ptr<Node> make_node(bool full, const Options& opt) {
    NodeConfig cfg;
    cfg.bind_address = "127.0.0.1";
    auto node        = std::make_unique<Node>(cfg);
    if (!full) return node;

    const std::string dir = scratch_dir().string();
    // A port nothing listens on: every attempt to leave the host lands here.
    const HostAddress nowhere{"127.0.0.1", 9};

    node->add_subsystem(std::make_unique<PubSub>());
    node->add_subsystem(std::make_unique<MessageJson>());
    node->add_subsystem(std::make_unique<FileTransfer>(dir));

    DhtDiscovery::Config dc;
    dc.bind_address        = "127.0.0.1";
    dc.enable_ipv6         = false;  // one loopback family is enough to idle on
    dc.bootstrap_nodes     = {nowhere};
    dc.discover_external_ip = false;
    node->add_subsystem(std::make_unique<DhtDiscovery>(std::move(dc)));

    node->add_subsystem(std::make_unique<MdnsDiscovery>());
    if (opt.port_mapping) node->add_subsystem(std::make_unique<PortMappingService>());
    node->add_subsystem(std::make_unique<HolePunch>());
    node->add_subsystem(std::make_unique<Relay>(Relay::Config{}));
    node->add_subsystem(std::make_unique<PeerExchange>());
    node->add_subsystem(std::make_unique<PingService>());
    node->add_subsystem(std::make_unique<ReconnectionService>(ReconnectionService::Config{}));

    Rendezvous::Config rz;
    rz.servers = {nowhere};
    node->add_subsystem(std::make_unique<Rendezvous>(std::move(rz)));

#ifdef RATS_BITTORRENT
    Bittorrent::Config bc;
    bc.client.listen_port   = 0;
    bc.client.download_path = dir;
    node->add_subsystem(std::make_unique<Bittorrent>(bc));
#endif
#ifdef RATS_STORAGE
    StorageConfig sc;
    sc.data_directory  = dir;
    sc.persist_to_disk = false;
    node->add_subsystem(std::make_unique<StorageManager>(sc));
#endif
    return node;
}

void sleep_s(double s) { std::this_thread::sleep_for(std::chrono::duration<double>(s)); }

double ns_since(Clock::time_point t0) {
    return std::chrono::duration<double, std::nano>(Clock::now() - t0).count();
}

void measure(const char* variant, bool full, const Options& opt, int rounds) {
    const std::string idle_name  = std::string("idle<") + variant + ">";
    const std::string start_name = std::string("start<") + variant + ">";
    const std::string stop_name  = std::string("stop<") + variant + ">";
    const bool want_idle  = bench::claim(idle_name);
    const bool want_start = bench::claim(start_name);
    const bool want_stop  = bench::claim(stop_name);
    if (!want_idle && !want_start && !want_stop) return;

    bench::Result idle, start, stop;
    idle.name  = idle_name;   idle.label  = variant; idle.group  = "Idle: CPU per second";
    start.name = start_name;  start.label = variant; start.group = "Node::start()";
    stop.name  = stop_name;   stop.label  = variant; stop.group  = "Node::stop()";
    idle.iters = start.iters = stop.iters = 1;
    std::vector<double> threads, wakeups, rss, cycles;

    for (int r = 0; r < rounds; ++r) {
        auto node = make_node(full, opt);

        auto t0 = Clock::now();
        if (!node->start()) {
            std::fprintf(stderr, "bench_node: %s node failed to start\n", variant);
            std::exit(1);
        }
        start.round_ns.push_back(ns_since(t0));

        sleep_s(opt.settle_s);
        const Snapshot a = snapshot();
        t0               = Clock::now();
        sleep_s(opt.idle_s);
        const Snapshot b    = snapshot();
        const double   secs = std::chrono::duration<double>(Clock::now() - t0).count();

        idle.round_ns.push_back((b.cpu_s - a.cpu_s) * 1e9 / secs);
        threads.push_back(b.threads);
        wakeups.push_back(static_cast<double>(b.switches - a.switches) / secs);
        rss.push_back(static_cast<double>(b.rss));
        cycles.push_back(static_cast<double>(b.cycles - a.cycles) / secs);

        t0 = Clock::now();
        node->stop();
        stop.round_ns.push_back(ns_since(t0));

        std::printf("  %-5s round %d: %d threads, %.0f wakeups/s, %.2f ms CPU/s, start %.1f ms, stop %.1f ms\n",
                    variant, r + 1, b.threads, wakeups.back(), idle.round_ns.back() / 1e6,
                    start.round_ns.back() / 1e6, stop.round_ns.back() / 1e6);
        std::fflush(stdout);
    }
    idle.counter("thread_count", threads).counter("wakeups_per_s", wakeups).counter("rss", rss, bench::Unit::Bytes);
#if defined(_WIN32)
    idle.counter("cycles_per_s", cycles);
#endif
    if (want_idle) bench::submit(idle);
    if (want_start) bench::submit(start);
    if (want_stop) bench::submit(stop);
}

}  // namespace

int main(int argc, char** argv) {
    bench::init(argc, argv);
    Options opt;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a.rfind("--idle=", 0) == 0)        opt.idle_s = std::atof(a.c_str() + 7);
        else if (a.rfind("--settle=", 0) == 0) opt.settle_s = std::atof(a.c_str() + 9);
        else if (a == "--port-mapping")        opt.port_mapping = true;
        else if (a == "--help") {
            std::printf("bench_node [--idle=<s>] [--settle=<s>] [--port-mapping] [--benchmark_*]\n");
            return 0;
        } else {
            std::fprintf(stderr, "bench_node: unknown argument %s\n", a.c_str());
            return 2;
        }
    }
    // Library errors only, on stderr: at INFO it logs a line per socket and connection.
    degitx::log::add_sink(degitx::log::console_sink());
    static_cast<void>(degitx::log::set_levels("error")); // a bare level is always valid

    const int rounds = bench::detail::state().repetitions > 0 ? bench::detail::state().repetitions : 3;
    if (!bench::listing())
        bench::banner("Node footprint", "threads, wakeups and CPU of a node that has nothing to do");
    measure("bare", false, opt, rounds);
    measure("full", true, opt, rounds);
    return 0;
}
