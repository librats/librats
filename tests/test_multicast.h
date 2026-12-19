#pragma once

// mDNS on the loopback interface, so that the tests neither need a network nor are heard on one.

#include "librats/core/bytes.h"
#include "librats/mdns/dns_message.h"
#include "librats/node/tasks.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/loop_thread.hpp>
#include <degitx/async/task.hpp>
#include <degitx/net/interfaces.hpp>
#include <degitx/net/udp.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <future>
#include <iterator>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace librats::test {

using Interfaces = std::vector<degitx::net::NetworkInterface>;

inline Interfaces loopback_only() {
    Interfaces all = degitx::net::network_interfaces().value();
    std::erase_if(all, [](const auto& nic) { return !nic.loopback || !nic.up; });
    return all;
}

// Waits for what another thread is about to do.
template <class Predicate>
bool soon(Predicate predicate, std::chrono::milliseconds limit = std::chrono::seconds(10)) {
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (!predicate()) {
        if (std::chrono::steady_clock::now() > deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

// Somebody else on the network, who says what it is told to and notes down what there is to hear.
class MdnsWire {
public:
    static constexpr librats::IpAddress kGroup = librats::IpAddress::v4(224, 0, 0, 251);
    static constexpr std::uint16_t kPort = 5353;

    MdnsWire() : thread_(degitx::async::LoopThread::create().value()) {
        EXPECT_TRUE(thread_->start());
        run([this] {
            const std::uint32_t loopback = loopback_only().at(0).index;
            socket_ = degitx::net::UdpSocket::bind(
                          thread_->loop(),
                          {.ip = librats::IpAddress::any(librats::IpFamily::v4), .port = kPort},
                          {.share_port = true, .packet_info = true})
                          .value();
            EXPECT_TRUE(socket_.join_group(kGroup, loopback));
            EXPECT_TRUE(socket_.set_multicast_interface(loopback));
        });
        tasks_.emplace(thread_->loop());
        tasks_->spawn(listen());
    }
    MdnsWire(const MdnsWire&) = delete;
    MdnsWire& operator=(const MdnsWire&) = delete;
    MdnsWire(MdnsWire&&) = delete;
    MdnsWire& operator=(MdnsWire&&) = delete;
    ~MdnsWire() {
        tasks_.reset();
        run([this] { socket_.close(); });
        EXPECT_TRUE(thread_->stop());
    }

    void say(const dns::Message& message) {
        const Bytes bytes = dns::encode(message).value();
        run([&] {
            EXPECT_TRUE(socket_.try_send_to(std::as_bytes(std::span(bytes)),
                                            {.ip = kGroup, .port = kPort}));
        });
    }

    // How many of the messages heard are questions for, or announcements of, `name`.
    std::size_t questions(const std::string& name) {
        const std::lock_guard lock(mutex_);
        return static_cast<std::size_t>(std::ranges::count_if(heard_, [&](const auto& message) {
            return !message.response && !message.questions.empty() &&
                   message.questions[0].name == name;
        }));
    }
    std::vector<dns::Message> announcements(const std::string& name) {
        const std::lock_guard lock(mutex_);
        std::vector<dns::Message> found;
        std::ranges::copy_if(heard_, std::back_inserter(found), [&](const auto& message) {
            return message.response && !message.answers.empty() &&
                   std::get<dns::Ptr>(message.answers[0].data).instance.starts_with(name);
        });
        return found;
    }

private:
    template <class Work>
    void run(Work work) {
        std::promise<void> done;
        thread_->loop().post([&] {
            work();
            done.set_value();
        });
        done.get_future().wait();
    }

    degitx::async::Task<void> listen() {
        std::vector<std::byte> buffer(dns::kMaxMessageSize);
        while (const auto datagram = co_await socket_.receive_from(buffer)) {
            auto message =
                dns::decode(to_uint8(std::as_bytes(std::span(buffer)).first(datagram->size)));
            // An announcement of another kind (the system's own) has no PTR in front.
            const bool known =
                message && (!message->response || message->answers.empty() ||
                            std::holds_alternative<dns::Ptr>(message->answers[0].data));
            if (known && datagram->to.is_multicast()) {
                const std::lock_guard lock(mutex_);
                heard_.push_back(*std::move(message));
            }
        }
    }

    std::unique_ptr<degitx::async::LoopThread> thread_;
    degitx::net::UdpSocket socket_;
    std::mutex mutex_;
    std::vector<dns::Message> heard_;
    std::optional<Tasks> tasks_;
};

} // namespace librats::test
