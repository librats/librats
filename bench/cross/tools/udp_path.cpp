// udp_path — a UDP forwarder that behaves like one network path: a bottleneck of a
// given rate with a drop-tail queue, a propagation delay, and random loss.
//
//   udp_path --to 127.0.0.1:9000 --rtt-ms 40 --mbit 100 --queue-kb 500 --loss 1 --seed 1
//
// Prints "READY 127.0.0.1:<port>"; one client dials that port instead of the server.
// Loss is per datagram and per direction. The loop spins, because an operating
// system's sleep is coarser than the times modelled here: it costs one core, in a
// process of its own, so nothing measured is charged for it. Ends when stdin closes.
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <random>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <mmsystem.h>
#ifndef SIO_UDP_CONNRESET   // missing from MinGW's headers
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
using Sock = SOCKET;
using Len = int;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
using Sock = int;
using Len = socklen_t;
#endif

using Clock = std::chrono::steady_clock;
using Ns = std::chrono::nanoseconds;

namespace {

struct Packet { Clock::time_point due; std::vector<char> data; };

/// One direction: serialiser, drop-tail queue in front of it, delay behind it, loss.
struct Direction {
    double ns_per_byte;
    double queue_ns;       // the queue's depth, as time at the bottleneck's rate
    Ns delay;
    double loss;
    std::mt19937_64 rng;
    Clock::time_point free_at{};
    std::deque<Packet> flying;
    uint64_t passed = 0, lost = 0, dropped = 0;

    void offer(const char* p, size_t n) {
        const auto now = Clock::now();
        if (free_at < now) free_at = now;
        if (static_cast<double>((free_at - now).count()) > queue_ns) { ++dropped; return; }
        free_at += Ns(static_cast<int64_t>(ns_per_byte * static_cast<double>(n + 28)));
        // A lost datagram still took its turn at the bottleneck: it is lost beyond it.
        if (std::uniform_real_distribution<double>(0, 100)(rng) < loss) { ++lost; return; }
        ++passed;
        flying.push_back({free_at + delay, std::vector<char>(p, p + n)});
    }
};

Sock open_socket() {
    Sock s = socket(AF_INET, SOCK_DGRAM, 0);
    int size = 8 << 20;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&size), sizeof size);
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&size), sizeof size);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) { std::perror("bind"); std::exit(1); }
#ifdef _WIN32
    u_long on = 1;
    ioctlsocket(s, FIONBIO, &on);
    BOOL off = FALSE;   // an ICMP unreachable must not fail the next recvfrom
    DWORD got = 0;
    WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof off, nullptr, 0, &got, nullptr, nullptr);
#else
    fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK);
#endif
    return s;
}

} // namespace

int main(int argc, char** argv) {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    timeBeginPeriod(1);
#endif
    std::map<std::string, std::string> a{{"rtt-ms", "40"}, {"mbit", "100"}, {"queue-kb", "500"}, {"loss", "0"}, {"seed", "1"}};
    for (int i = 1; i + 1 < argc; i += 2) a[argv[i] + 2] = argv[i + 1];
    const std::string to = a["to"];
    sockaddr_in server{};
    server.sin_family = AF_INET;
    server.sin_port = htons(static_cast<uint16_t>(std::atoi(to.substr(to.rfind(':') + 1).c_str())));
    inet_pton(AF_INET, to.substr(0, to.rfind(':')).c_str(), &server.sin_addr);

    const double ns_per_byte = 8000.0 / std::atof(a["mbit"].c_str());
    const auto direction = [&](uint64_t salt) {
        return Direction{ns_per_byte, std::atof(a["queue-kb"].c_str()) * 1024 * ns_per_byte,
                         Ns(static_cast<int64_t>(std::atof(a["rtt-ms"].c_str()) * 5e5)),
                         std::atof(a["loss"].c_str()), std::mt19937_64(std::strtoull(a["seed"].c_str(), nullptr, 10) * 2 + salt)};
    };
    Direction up = direction(0), down = direction(1);
    const Sock front = open_socket(), back = open_socket();
    sockaddr_in self{}, client{};
    Len len = sizeof self;
    getsockname(front, reinterpret_cast<sockaddr*>(&self), &len);
    std::printf("READY 127.0.0.1:%d\n", ntohs(self.sin_port));
    std::fflush(stdout);

    std::atomic<bool> stop{false};
    std::thread([&] { while (std::getchar() != EOF) {} stop = true; }).detach();

    std::vector<char> buf(65536);
    while (!stop.load(std::memory_order_relaxed)) {
        for (int i = 0; i < 32; ++i) {
            sockaddr_in from{};
            len = sizeof from;
            const auto n = recvfrom(front, buf.data(), static_cast<int>(buf.size()), 0, reinterpret_cast<sockaddr*>(&from), &len);
            if (n <= 0) break;
            client = from;
            up.offer(buf.data(), static_cast<size_t>(n));
        }
        for (int i = 0; i < 32; ++i) {
            const auto n = recvfrom(back, buf.data(), static_cast<int>(buf.size()), 0, nullptr, nullptr);
            if (n <= 0) break;
            down.offer(buf.data(), static_cast<size_t>(n));
        }
        const auto release = [now = Clock::now()](Direction& d, Sock s, const sockaddr_in& dest) {
            while (!d.flying.empty() && d.flying.front().due <= now) {
                const auto& p = d.flying.front().data;
                sendto(s, p.data(), static_cast<int>(p.size()), 0, reinterpret_cast<const sockaddr*>(&dest), sizeof dest);
                d.flying.pop_front();
            }
        };
        release(up, back, server);
        release(down, front, client);
    }
    std::fprintf(stderr, "udp_path up: passed %llu lost %llu queue-dropped %llu; down: passed %llu lost %llu queue-dropped %llu\n",
                 (unsigned long long)up.passed, (unsigned long long)up.lost, (unsigned long long)up.dropped,
                 (unsigned long long)down.passed, (unsigned long long)down.lost, (unsigned long long)down.dropped);
}
