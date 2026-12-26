// 10_live_messages — messages that are worth delivering only while they are fresh.
//
// A video frame that arrives a second late is of no use, and worse: while it is
// being delivered, the frames behind it get late too. So a message can be given a
// lifetime. It then arrives within that time or not at all, and one that cannot make
// it is dropped whole, in favour of the next. The receiver needs nothing special.
//
// The sender here makes 30 "frames" a second, about 4 Mbit/s. The receiver prints
// how many arrived, how many are missing, and how far the picture has fallen behind.
//
//   live_messages <listen_port> [connect_host connect_port] [--narrow] [--reliable]
//
//   ./live_messages 9000                                       # terminal 1: receiver
//   ./live_messages 9001 127.0.0.1 9000                        # everything fits
//   ./live_messages 9001 127.0.0.1 9000 --narrow               # half of it does
//   ./live_messages 9001 127.0.0.1 9000 --narrow --reliable    # the same, no lifetime
//
// --narrow holds the connection to 2 Mbit/s, half of what the stream needs. With a
// lifetime about every second frame is missing and the others are on time. With
// --reliable none is missing and the picture falls behind by another half a second
// every second, until the queue is full and the peer is dropped as a slow consumer.
// Ctrl-C to quit.

#include <librats/node/node.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace librats;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace {

constexpr auto     kFrameInterval = 33ms;       // about 30 a second
constexpr size_t   kFrameSize     = 16 * 1024;
constexpr auto     kLifetime      = 150ms;
constexpr uint64_t kNarrow        = 2'000'000;  // bits per second

// Live messages come in no particular order, so each frame begins with its number.
void write_number(std::vector<uint8_t>& frame, uint32_t number) {
    for (size_t i = 0; i < 4; ++i) frame[i] = static_cast<uint8_t>(number >> (8 * i));
}
uint32_t read_number(ByteView frame) {
    uint32_t number = 0;
    for (size_t i = 0; i < 4; ++i) number |= static_cast<uint32_t>(frame.data()[i]) << (8 * i);
    return number;
}

// What the receiver has seen. Filled on a network thread, printed on the main one.
struct Picture {
    std::mutex        mutex;
    bool              started = false;
    uint32_t          first = 0, last = 0;  // frame numbers
    Clock::time_point first_at;
    uint32_t          arrived = 0;
    Clock::duration   behind{0};

    void take(uint32_t number) {
        const auto                  now = Clock::now();
        std::lock_guard<std::mutex> lock(mutex);
        if (!started) {
            started  = true;
            first    = last = number;
            first_at = now;
        }
        if (number < first) return;  // overtaken by the one we began with
        ++arrived;
        last = (std::max)(last, number);
        // When it was due, going by the first one: no need for the two clocks to agree.
        behind = now - (first_at + (number - first) * kFrameInterval);
    }

    void restart() {
        std::lock_guard<std::mutex> lock(mutex);
        started = false;
        arrived = 0;
    }

    void print() {
        std::lock_guard<std::mutex> lock(mutex);
        if (!started) return;
        std::cout << "arrived " << arrived << "   missing " << (last - first + 1 - arrived) << "   behind "
                  << (std::max<int64_t>)(0, std::chrono::duration_cast<std::chrono::milliseconds>(behind).count())
                  << " ms" << std::endl;
    }
};

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args;
    bool narrow = false, reliable = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--narrow")        narrow = true;
        else if (a == "--reliable") reliable = true;
        else                        args.push_back(a);
    }
    if (args.empty()) {
        std::cerr << "usage: " << argv[0]
                  << " <listen_port> [connect_host connect_port] [--narrow] [--reliable]\n";
        return 1;
    }

    // Before the node, so that they outlive it: its callbacks use them.
    Picture               picture;
    std::atomic<uint32_t> delivered{0}, dropped{0};

    NodeConfig config;
    config.listen_port  = static_cast<uint16_t>(std::stoi(args[0]));
    config.bind_address = "::";

    Node node(config);

    node.on_peer_connected([&](const Peer& peer) {
        std::cout << "[+] connected: " << peer.id().short_hex() << std::endl;
        picture.restart();
        // For real this is for several connections that share one uplink. Here it plays
        // a slow network. UDP connections only; the system paces TCP by itself.
        if (narrow) node.set_send_ceiling(peer.id(), kNarrow);
    });
    node.on_peer_disconnected([](const PeerId& id, CloseReason reason) {
        std::cout << "[-] disconnected: " << id.short_hex() << " (" << to_string(reason) << ")" << std::endl;
    });
    node.on("video", [&](const Peer&, ByteView frame) {
        if (frame.size() == kFrameSize) picture.take(read_number(frame));
    });
    // What became of each tagged message. How a real sender knows that the receiver is
    // missing something, and that it is time for a new keyframe.
    node.on_live_outcome(MessageType::App, [&](const Peer&, uint64_t /*tag*/, bool arrived) {
        ++(arrived ? delivered : dropped);
    });

    if (Status started = node.start(); !started) {
        std::cerr << "failed to start node: " << started.error().message() << "\n";
        return 1;
    }
    std::cout << "node " << node.local_id().short_hex() << " on port " << node.listen_port() << std::endl;

    if (args.size() < 3) {
        for (;;) {
            std::this_thread::sleep_for(1s);
            picture.print();
        }
    }

    node.connect(args[1], static_cast<uint16_t>(std::stoi(args[2])));

    std::vector<uint8_t> frame(kFrameSize);
    auto                 next = Clock::now();
    for (uint32_t number = 0;; ++number) {
        write_number(frame, number);

        SendOptions options;  // reliable, unless it is given a lifetime
        if (!reliable) {
            options.lifetime = kLifetime;
            options.tag      = number + 1;  // asks for on_live_outcome; any number but 0
        }
        node.broadcast("video", ByteView(frame), options);

        if (!reliable && number % 30 == 29)
            std::cout << "delivered " << delivered << "   dropped " << dropped << std::endl;

        next += kFrameInterval;
        std::this_thread::sleep_until(next);
    }
}
