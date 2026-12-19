// bench_file.cpp: FileTransfer end to end.
//
// Two nodes in this process, connected over loopback, one sending files to the other: read,
// hashed, encrypted, sent, received, written, hashed again and moved into place. The files are in
// the system's cache, so this is the cost of the code and not of a disk.
//
//   one<tcp|udp>    one large file
//   many<tcp>       sixteen files at once, the same bytes in all
//   tree<tcp>       a directory of small files, where what is done per file counts
//
// Each reports the time per MiB, and as counters MB/s and the CPU seconds a gigabyte costs both
// ends together. --mib=<n> sets the size (256).

#include "framework/bench.h"

#include "librats/node/node.h"
#include "librats/subsystems/file_transfer.h"

#include <degitx/log/logger.hpp>
#include <degitx/log/sinks.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
    #include <windows.h>
#else
    #include <sys/resource.h>
#endif

using namespace librats;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace {

double cpu_seconds() {
#if defined(_WIN32)
    FILETIME created, exited, kernel, user;
    if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) return 0.0;
    const auto seconds = [](const FILETIME& t) {
        return static_cast<double>((static_cast<std::uint64_t>(t.dwHighDateTime) << 32) | t.dwLowDateTime) * 1e-7;
    };
    return seconds(kernel) + seconds(user);
#else
    rusage use{};
    getrusage(RUSAGE_SELF, &use);
    return static_cast<double>(use.ru_utime.tv_sec + use.ru_stime.tv_sec) +
           static_cast<double>(use.ru_utime.tv_usec + use.ru_stime.tv_usec) * 1e-6;
#endif
}

[[noreturn]] void die(const std::string& what) {
    std::fprintf(stderr, "bench_file: %s\n", what.c_str());
    std::exit(1);
}

bool wait_for(const std::function<bool()>& done, std::chrono::seconds limit) {
    for (const auto end = Clock::now() + limit; Clock::now() < end;) {
        if (done()) return true;
        std::this_thread::sleep_for(std::chrono::microseconds(200));
    }
    return done();
}

void make_file(const fs::path& path, std::size_t size) {
    std::vector<char> block(1 << 20);
    for (std::size_t i = 0; i < block.size(); ++i) block[i] = static_cast<char>(i * 131 + (i >> 9));
    std::ofstream out(path, std::ios::binary);
    for (std::size_t done = 0; done < size;) {
        const std::size_t n = (std::min)(block.size(), size - done);
        out.write(block.data(), static_cast<std::streamsize>(n));
        done += n;
    }
    if (!out) die("cannot write " + path.string());
}

struct Pair {
    explicit Pair(TransportKind wire, const fs::path& dir)
        : server(config(wire, true)), client(config(wire, false)) {
        const std::string temp = (dir / "temp").string();
        receive = server.add_subsystem(std::make_unique<FileTransfer>(temp));
        send    = client.add_subsystem(std::make_unique<FileTransfer>(temp));
        receive->on_offer([this, dir](const FileTransfer::Offer& o) {
            const std::string to = (dir / "received" / (std::to_string(o.id) + o.name)).string();
            if (!receive->accept(o.from, o.id, to)) die("accept failed");
        });
        receive->on_complete([this](const PeerId&, std::uint64_t, bool ok, const std::string&) {
            finished_at = Clock::now();
            ok ? ++completed : ++failed;
        });
        if (!server.start() || !client.start()) die("a node did not start");
        client.connect("127.0.0.1", server.listen_port());
        if (!wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }, std::chrono::seconds(10)))
            die("the nodes did not connect");
    }
    ~Pair() {
        client.stop();
        server.stop();
    }
    Pair(const Pair&) = delete;
    Pair& operator=(const Pair&) = delete;

    static NodeConfig config(TransportKind wire, bool listen) {
        NodeConfig c;
        c.bind_address          = "127.0.0.1";
        c.enable_listen         = listen;
        c.preferred_transport   = wire;
        c.transport_fallback_ms = 0;
        return c;
    }

    std::atomic<Clock::time_point> finished_at{};
    std::atomic<int> completed{0}, failed{0};
    Node          server, client;
    FileTransfer* receive = nullptr;
    FileTransfer* send    = nullptr;
};

void measure(const char* name, const char* group, TransportKind wire, const fs::path& dir, double mib,
             int transfers, int rounds, const std::function<Result<std::uint64_t>(Pair&, int)>& offer) {
    if (!bench::claim(name)) return;
    bench::Result r;
    r.name  = name;
    r.label = name;
    r.group = group;
    r.iters = 1;
    r.set_bytes(1 << 20);
    std::vector<double> speed, cpu;
    for (int round = 0; round <= rounds; ++round) {
        Pair pair(wire, dir);
        const double cpu_before = cpu_seconds();
        const auto   start      = Clock::now();
        for (int i = 0; i < transfers; ++i)
            if (!offer(pair, i)) die("the offer failed");
        if (!wait_for([&] { return pair.completed + pair.failed == transfers; }, std::chrono::seconds(120)) ||
            pair.failed != 0)
            die(std::string(name) + ": the transfer failed");
        const double seconds = std::chrono::duration<double>(pair.finished_at.load() - start).count();
        const double used    = cpu_seconds() - cpu_before;
        std::error_code ignored;
        fs::remove_all(dir / "received", ignored);
        if (round == 0) continue;  // the files come into the cache
        r.round_ns.push_back(seconds * 1e9 / mib);
        speed.push_back(mib * 1.048576 / seconds);
        cpu.push_back(used / (mib / 1024));
    }
    std::printf("  %-10s", name);
    for (std::size_t i = 0; i < speed.size(); ++i) std::printf("  %7.0f MB/s %5.2f CPU s/GiB", speed[i], cpu[i]);
    std::printf("\n");
    std::fflush(stdout);
    r.counter("mb_per_s", speed).counter("cpu_s_per_gib", cpu);
    bench::submit(r);
}

}  // namespace

int main(int argc, char** argv) {
    bench::init(argc, argv);
    std::size_t mib = 256;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a.rfind("--mib=", 0) == 0) {
            mib = static_cast<std::size_t>((std::max)(16, std::atoi(a.c_str() + 6)));
        } else {
            std::fprintf(stderr, "bench_file [--mib=<n>] [--benchmark_*]\n");
            return a == "--help" ? 0 : 2;
        }
    }
    degitx::log::add_sink(degitx::log::console_sink());
    static_cast<void>(degitx::log::set_levels("error"));  // a bare level is always valid

    const int rounds = bench::detail::state().repetitions > 0 ? bench::detail::state().repetitions : 3;
    const fs::path dir = fs::temp_directory_path() / "librats_bench_file";
    constexpr int kMany = 16, kTree = 2000;
    constexpr std::size_t kSmall = 4096;
    if (!bench::listing()) {
        bench::banner("File transfer", "two nodes over loopback, files in the system's cache");
        std::error_code ignored;
        fs::remove_all(dir, ignored);
        fs::create_directories(dir / "tree");
        make_file(dir / "one", mib << 20);
        for (int i = 0; i < kMany; ++i) make_file(dir / ("many" + std::to_string(i)), (mib << 20) / kMany);
        for (int i = 0; i < kTree; ++i) make_file(dir / "tree" / std::to_string(i), kSmall);
    }
    const auto file = [&](const std::string& name) {
        return [path = (dir / name).string()](Pair& p, int) { return p.send->send_file(p.server.local_id(), path); };
    };
    const double size = static_cast<double>(mib);
    measure("one<tcp>", "One large file", TransportKind::Tcp, dir, size, 1, rounds, file("one"));
    measure("one<udp>", "One large file", TransportKind::Udp, dir, size, 1, rounds, file("one"));
    measure("many<tcp>", "Sixteen files at once", TransportKind::Tcp, dir, size, kMany, rounds,
            [&](Pair& p, int i) {
                return p.send->send_file(p.server.local_id(), (dir / ("many" + std::to_string(i))).string());
            });
    measure("tree<tcp>", "2000 files of 4 KiB", TransportKind::Tcp, dir,
            static_cast<double>(kTree * kSmall) / (1 << 20), 1, rounds, [&](Pair& p, int) {
                return p.send->send_directory(p.server.local_id(), (dir / "tree").string());
            });
    if (!bench::listing()) {
        std::error_code ignored;
        fs::remove_all(dir, ignored);
    }
    return 0;
}
