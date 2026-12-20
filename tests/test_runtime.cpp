#include "librats/node/node.h"
#include "librats/node/runtime.h"
#include "librats/node/tasks.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/loop_thread.hpp>
#include <degitx/async/sleep.hpp>
#include <degitx/async/thread_pool.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <future>
#include <latch>
#include <memory>
#include <optional>
#include <thread>

#include "test_paths.h"
#include "test_status.h"

using namespace librats;
using namespace std::chrono_literals;

namespace async = degitx::async;

namespace {

// Sets `cancelled` when its wait is, not before.
async::Task<void> wait_for_cancel(std::atomic<int>& started, std::atomic<int>& cancelled) {
    ++started;
    if (co_await async::sleep_for(1h) == Errc::cancelled) {
        ++cancelled;
    }
}

async::Task<void> set_value(std::promise<std::thread::id>& ran_on) {
    ran_on.set_value(std::this_thread::get_id());
    co_return;
}

std::unique_ptr<async::LoopThread> make_loop_thread() {
    return async::LoopThread::create().value();
}

// Keeps every thread of a pool busy from its making until its end.
class Busy {
public:
    explicit Busy(async::ThreadPool& pool) {
        const auto begun =
            std::make_shared<std::latch>(static_cast<std::ptrdiff_t>(pool.workers()));
        for (std::size_t i = 0; i < pool.workers(); ++i) {
            pool.submit([begun, end = end_] {
                begun->count_down();
                end.wait();
            });
        }
        begun->wait();
    }
    Busy(const Busy&) = delete;
    Busy& operator=(const Busy&) = delete;
    Busy(Busy&&) = delete;
    Busy& operator=(Busy&&) = delete;
    ~Busy() { over_.set_value(); }

private:
    std::promise<void> over_;
    std::shared_future<void> end_ = over_.get_future().share();
};

NodeConfig quiet_config(bool listen) {
    NodeConfig config;
    config.bind_address = "127.0.0.1";
    config.enable_listen = listen;
    config.enable_network_monitor = false;
    config.protocol = librats_test::test_protocol();
    return config;
}

} // namespace

TEST(RuntimeTest, GivesTheLoopItWasStartedWithAndAPoolOfItsOwn) {
    const auto network = make_loop_thread();
    ASSERT_OK(network->start());
    Runtime runtime;
    ASSERT_OK(runtime.start(network->loop()));
    EXPECT_EQ(&runtime.loop(), &network->loop());

    std::promise<std::thread::id> loop_thread;
    runtime.loop().post([&] { loop_thread.set_value(std::this_thread::get_id()); });
    std::promise<std::thread::id> pool_thread;
    runtime.pool().submit([&] { pool_thread.set_value(std::this_thread::get_id()); });
    const std::thread::id loop = loop_thread.get_future().get();
    const std::thread::id pool = pool_thread.get_future().get();
    EXPECT_NE(loop, std::this_thread::get_id());
    EXPECT_NE(pool, std::this_thread::get_id());
    EXPECT_NE(pool, loop);
}

// What was handed over before the end still runs, and the next run is as good as the first.
TEST(RuntimeTest, EndsWithNothingLeftBehindAndStartsAgain) {
    const auto network = make_loop_thread();
    Runtime runtime;
    runtime.stop(); // not running: nothing to do
    std::atomic<int> ran{0};
    for (int run = 1; run <= 3; ++run) {
        ASSERT_OK(runtime.start(network->loop()));
        for (int i = 0; i < 100; ++i) {
            runtime.pool().submit([&] { ++ran; });
        }
        runtime.stop();
        EXPECT_EQ(ran, 100 * run);
    }
}

TEST(TasksTest, RunOnTheLoopAndEndWithTheirOwner) {
    const auto network = make_loop_thread();
    ASSERT_OK(network->start());

    std::atomic<int> started{0};
    std::atomic<int> cancelled{0};
    {
        Tasks tasks(network->loop());
        std::promise<std::thread::id> ran_on;
        tasks.spawn(set_value(ran_on));
        EXPECT_NE(ran_on.get_future().get(), std::this_thread::get_id());
        for (int i = 0; i < 10; ++i) {
            tasks.spawn(wait_for_cancel(started, cancelled));
        }
    }
    // Spawned before the end, so each one ran, and was cancelled, before it.
    EXPECT_EQ(started, 10);
    EXPECT_EQ(cancelled, 10);

    const Tasks none(network->loop()); // nothing to wait for
}

// A subsystem is attached once, and has the loop and the pool in every run of its node.
TEST(RuntimeTest, ServesASubsystemInEveryRun) {
    struct Worker final : Subsystem {
        Runtime* runtime = nullptr;
        std::atomic<int> pooled{0};
        std::atomic<int> started{0};
        std::atomic<int> cancelled{0};
        std::optional<Tasks> tasks;

        void attach(NodeContext& ctx) override { runtime = &ctx.runtime; }
        Status start() override {
            tasks.emplace(runtime->loop());
            tasks->spawn(wait_for_cancel(started, cancelled));
            runtime->pool().submit([this] { ++pooled; });
            return {};
        }
        void stop() override { tasks.reset(); }
    };

    Node node(quiet_config(false));
    auto* const worker = node.add_subsystem(std::make_unique<Worker>());
    for (int run = 1; run <= 3; ++run) {
        ASSERT_OK(node.start());
        node.stop();
        EXPECT_EQ(worker->pooled, run);
        EXPECT_EQ(worker->started, run);
        EXPECT_EQ(worker->cancelled, run);
    }
}

// A name that nobody answers for keeps its thread for many seconds: a file must not wait for it.
TEST(RuntimeTest, LookupsHoldUpNothingElse) {
    const auto network = make_loop_thread();
    Runtime runtime;
    ASSERT_OK(runtime.start(network->loop()));
    const Busy lookups(runtime.resolver());
    std::promise<void> ran;
    runtime.pool().submit([&] { ran.set_value(); });
    EXPECT_EQ(ran.get_future().wait_for(10s), std::future_status::ready);
}

// Nor does a name wait for files, whoever asks for it.
TEST(RuntimeTest, ANameIsDialedWhileThePoolIsBusy) {
    struct Files final : Subsystem {
        Runtime* runtime = nullptr;
        std::optional<Busy> busy;

        void attach(NodeContext& ctx) override { runtime = &ctx.runtime; }
        Status start() override {
            busy.emplace(runtime->pool());
            return {};
        }
        void stop() override { busy.reset(); }
    };

    Node server(quiet_config(true));
    Node client(quiet_config(false));
    client.add_subsystem(std::make_unique<Files>());
    std::promise<void> connected;
    client.on_peer_connected([&](const Peer&) { connected.set_value(); });
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("localhost", server.listen_port());
    EXPECT_EQ(connected.get_future().wait_for(10s), std::future_status::ready);
    client.stop();
    server.stop();
}
