// The librats peer of the cross-library benchmark. See ../../README.md for the
// contract every peer implements. Uses only API that exists since 2.1, so the same
// file measures an old release and the current one.

#include "librats/node/node.h"
#if __has_include("librats/util/logger.h")
#include "librats/util/logger.h"      // before 4.0
#else
#include <degitx/log/logger.hpp>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

using namespace librats;
using Clock = std::chrono::steady_clock;

namespace {

void put_u64(uint8_t* p, uint64_t v) { std::memcpy(p, &v, 8); }   // little-endian hosts only
uint64_t get_u64(const uint8_t* p) { uint64_t v; std::memcpy(&v, p, 8); return v; }
uint32_t get_u32(const uint8_t* p) { uint32_t v; std::memcpy(&v, p, 4); return v; }

using Args = std::map<std::string, std::string>;
uint64_t num(const Args& a, const char* key, uint64_t fallback) {
    const auto it = a.find(key);
    return it == a.end() ? fallback : std::strtoull(it->second.c_str(), nullptr, 10);
}

void say(const std::string& line) {
    std::fputs((line + "\n").c_str(), stdout);
    std::fflush(stdout);
}
void wait_line() { std::string s; std::getline(std::cin, s); }
[[noreturn]] void die(const char* what) { std::fprintf(stderr, "peer_librats: %s\n", what); std::exit(1); }

NodeConfig config(const std::string& transport, bool listen) {
    NodeConfig c;
    c.bind_address = "127.0.0.1";
    c.protocol = "cross-bench/1";
    c.enable_listen = listen;
    c.enable_tcp = transport == "tcp";
    c.enable_udp = transport == "udp";
    c.preferred_transport = c.enable_udp ? TransportKind::Udp : TransportKind::Tcp;
    return c;
}

int listen(const Args& a) {
    Node node(config(a.at("transport"), true));
    // One reactor thread runs every handler, so this needs no lock.
    struct Rx { uint64_t bytes = 0, total = 0, acked = 0; uint32_t every = 0; Clock::time_point first; };
    auto states = std::make_shared<std::map<std::string, Rx>>();
    node.on("b", [states](const Peer& from, ByteView m) {
        if (m.size() == 0) return;
        const uint8_t* p = m.data();
        if (p[0] == 'P') { from.send("b", m); return; }
        Rx& rx = (*states)[from.id().to_hex()];
        if (p[0] == 'S') { rx = Rx{}; rx.total = get_u64(p + 1); rx.every = get_u32(p + 9); return; }
        if (rx.bytes == 0) rx.first = Clock::now();
        rx.bytes += m.size();
        if (rx.bytes - rx.acked >= rx.every || (rx.total && rx.bytes >= rx.total)) {
            rx.acked = rx.bytes;
            uint8_t ack[17] = {'A'};
            put_u64(ack + 1, rx.bytes);
            put_u64(ack + 9, static_cast<uint64_t>((Clock::now() - rx.first).count()));
            from.send("b", ByteView(ack, sizeof ack));
        }
    });
    if (!node.start()) die("listener did not start");
    say("READY 127.0.0.1:" + std::to_string(node.listen_port()));
    wait_line();              // SETTLE: nothing here is garbage-collected
    say("SETTLED");
    wait_line();
    say("SETTLED");
    wait_line();
    node.stop();
    return 0;
}

int dial(const Args& a) {
    const std::string addr = a.at("addr");
    const uint16_t port = static_cast<uint16_t>(std::stoi(addr.substr(addr.rfind(':') + 1)));
    const size_t n = num(a, "peers", 100);
    std::vector<std::unique_ptr<Node>> nodes;
    std::mutex mu;
    std::condition_variable cv;
    size_t up = 0;
    Clock::time_point last;
    for (size_t i = 0; i < n; ++i) {
        NodeConfig c = config(a.at("transport"), false);
        c.enable_network_monitor = false;
        nodes.push_back(std::make_unique<Node>(c));
        nodes.back()->on_peer_connected([&](Peer) {
            std::lock_guard lock(mu);
            ++up;
            last = Clock::now();
            cv.notify_one();
        });
        if (!nodes.back()->start()) die("dialer did not start");
    }
    say("PREPARED");
    wait_line();
    const auto t0 = Clock::now();
    for (auto& node : nodes) node->connect("127.0.0.1", port);
    std::unique_lock lock(mu);
    cv.wait_for(lock, std::chrono::seconds(20), [&] { return up == n; });
    const double ms = std::chrono::duration<double, std::milli>(last - t0).count();
    say("RESULT {\"connected\":" + std::to_string(up) + ",\"ms\":" + std::to_string(ms) + "}");
    lock.unlock();
    wait_line();
    for (auto& node : nodes) node->stop();
    return 0;
}

struct Sender {
    Node node;
    std::mutex mu;
    std::condition_variable cv;
    bool connected = false;
    uint64_t acked = 0, rx_ns = 0;
    std::optional<PeerId> peer;

    explicit Sender(const Args& a) : node(config(a.at("transport"), false)) {}
    void open(const Args& a) {
        node.on_peer_connected([this](Peer p) {
            std::lock_guard lock(mu);
            peer = p.id();
            connected = true;
            cv.notify_one();
        });
        if (!node.start()) die("sender did not start");
        const std::string addr = a.at("addr");
        node.connect("127.0.0.1", static_cast<uint16_t>(std::stoi(addr.substr(addr.rfind(':') + 1))));
        std::unique_lock lock(mu);
        if (!cv.wait_for(lock, std::chrono::seconds(15), [&] { return connected; })) die("no connection");
    }
};

int rtt(const Args& a) {
    Sender s(a);
    const size_t count = num(a, "count", 5000);
    std::string msg(num(a, "size", 64), 'P');
    std::vector<double> us;
    us.reserve(count);
    Clock::time_point t0;
    bool done = false;
    // The next ping leaves from the handler of the last echo: no thread hand-over in the figure.
    s.node.on("b", [&](const Peer& from, ByteView) {
        us.push_back(std::chrono::duration<double, std::micro>(Clock::now() - t0).count());
        if (us.size() < count) {
            t0 = Clock::now();
            from.send("b", ByteView(msg));
        } else {
            std::lock_guard lock(s.mu);
            done = true;
            s.cv.notify_one();
        }
    });
    s.open(a);
    say("PREPARED");
    wait_line();
    t0 = Clock::now();
    s.node.send(*s.peer, "b", ByteView(msg));
    std::unique_lock lock(s.mu);
    if (!s.cv.wait_for(lock, std::chrono::seconds(60), [&] { return done; })) die("rtt timed out");
    std::sort(us.begin(), us.end());
    char out[160];
    std::snprintf(out, sizeof out, "RESULT {\"p50_us\":%.2f,\"p99_us\":%.2f}", us[us.size() / 2], us[us.size() * 99 / 100]);
    say(out);
    lock.unlock();
    wait_line();
    s.node.stop();
    return 0;
}

int stream(const Args& a) {
    Sender s(a);
    const uint64_t frame = num(a, "frame", 65536), credit = num(a, "credit", 4 << 20);
    const uint64_t seconds = num(a, "seconds", 0);
    const uint64_t total = seconds ? 0 : num(a, "bytes", 1 << 30) / frame * frame;
    const uint32_t every = static_cast<uint32_t>(num(a, "ack", 256 << 10));
    s.node.on("b", [&](const Peer&, ByteView m) {
        if (m.size() != 17 || m.data()[0] != 'A') return;
        std::lock_guard lock(s.mu);
        s.acked = get_u64(m.data() + 1);
        s.rx_ns = get_u64(m.data() + 9);
        s.cv.notify_one();
    });
    s.open(a);
    say("PREPARED");
    wait_line();
    uint8_t start[13] = {'S'};
    put_u64(start + 1, total);
    std::memcpy(start + 9, &every, 4);
    s.node.send(*s.peer, "b", ByteView(start, sizeof start));
    std::string msg(frame, 'D');
    const auto t0 = Clock::now();
    const auto until = t0 + std::chrono::seconds(seconds ? seconds : 120);
    uint64_t sent = 0;
    while (total == 0 || sent < total) {
        {
            std::unique_lock lock(s.mu);
            if (!s.cv.wait_until(lock, until, [&] { return sent + frame - s.acked <= credit; })) break;
        }
        if (Clock::now() >= until) break;
        s.node.send(*s.peer, "b", ByteView(msg));
        sent += frame;
    }
    std::unique_lock lock(s.mu);
    if (total && !s.cv.wait_until(lock, until, [&] { return s.acked >= total; })) die("transfer timed out");
    const double secs = seconds ? static_cast<double>(seconds) : static_cast<double>(s.rx_ns) * 1e-9;
    char out[160];
    std::snprintf(out, sizeof out, "RESULT {\"bytes\":%llu,\"seconds\":%.6f}",
                  static_cast<unsigned long long>(s.acked), secs);
    say(out);
    lock.unlock();
    wait_line();
    s.node.stop();
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) die("usage: peer_librats listen|dial|rtt|stream --transport tcp|udp ...");
    Args a{{"transport", "tcp"}};
    for (int i = 2; i + 1 < argc; i += 2) a[argv[i] + 2] = argv[i + 1];
    // Errors only, on both: a log line per connection is not what is being measured.
#if __has_include("librats/util/logger.h")
    Logger::getInstance().set_log_level(LogLevel::ERROR);
#else
    static_cast<void>(degitx::log::set_levels("error"));
#endif
    const std::string mode = argv[1];
    if (mode == "listen") return listen(a);
    if (mode == "dial") return dial(a);
    if (mode == "rtt") return rtt(a);
    if (mode == "stream") return stream(a);
    die("unknown mode");
}
