#pragma once

// A peer that speaks one module's wire itself: a node without the module, which keeps what it is
// sent and sends what the test writes.
//
//     RawPeer raw(MessageType::Gossip);
//     raw.connect(node);
//     raw.send(node, hex("01 0004") + ascii("news"));
//     EXPECT_EQ(raw.next(), hex("03 0004") + ascii("news"));

#include "librats/node/node.h"

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <thread>
#include <utility>

#include "test_bytes.h"
#include "test_paths.h"
#include "test_status.h"

namespace librats::test {

inline Bytes bytes_of(const PeerId& id) {
    return {id.bytes().begin(), id.bytes().end()};
}

class RawPeer {
public:
    explicit RawPeer(MessageType type) : type_(type), node_(config()) {
        node_.on(type, [this](const Peer&, ByteView payload) {
            const std::lock_guard lock(mutex_);
            received_.push_back(payload.to_bytes());
            arrived_.notify_all();
        });
    }
    RawPeer(const RawPeer&) = delete;
    RawPeer& operator=(const RawPeer&) = delete;
    ~RawPeer() { node_.stop(); }

    // Starts this node and connects it to `target`, which is running and listens.
    void connect(Node& target) {
        ASSERT_OK(node_.start());
        node_.connect("127.0.0.1", target.listen_port());
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!target.peer(id()) || !node_.peer(target.local_id())) {
            ASSERT_LT(std::chrono::steady_clock::now(), deadline) << "did not connect";
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    [[nodiscard]] PeerId id() const { return node_.local_id(); }

    void send(const Node& target, const Bytes& message) {
        node_.send(target.local_id(), type_, ByteView(message));
    }

    // The next message received, in order; an empty one if none comes in time.
    Bytes next(std::chrono::milliseconds timeout = std::chrono::seconds(10)) {
        std::unique_lock lock(mutex_);
        if (!arrived_.wait_for(lock, timeout, [this] { return !received_.empty(); })) {
            return {};
        }
        Bytes message = std::move(received_.front());
        received_.pop_front();
        return message;
    }

    // The next message whose byte at `at` is `op`, skipping the others.
    Bytes next_op(std::size_t at, std::uint8_t op) {
        while (true) {
            Bytes message = next();
            if (message.empty() || (message.size() > at && message[at] == op)) {
                return message;
            }
        }
    }

    // A listening configuration for the node under test as well.
    static NodeConfig config() {
        NodeConfig config;
        config.bind_address = "127.0.0.1";
        config.protocol = librats_test::test_protocol();
        return config;
    }

private:
    MessageType type_;
    std::mutex mutex_;
    std::condition_variable arrived_;
    std::deque<Bytes> received_;
    Node node_; // last: its callback uses the members above
};

} // namespace librats::test
