#include <gtest/gtest.h>

#include "librats/bittorrent/reactor.h"

#include <atomic>
#include <chrono>
#include <thread>

using namespace librats;
using namespace librats::bittorrent;

TEST(BtReactor, PostRunsTaskOnLoop) {
    Reactor r;
    bool ran = false;
    r.post([&] { ran = true; });
    r.run_one(50);
    EXPECT_TRUE(ran);
}

TEST(BtReactor, TimerFires) {
    Reactor r;
    bool fired = false;
    r.schedule(std::chrono::milliseconds(5), [&] { fired = true; });
    for (int i = 0; i < 100 && !fired; ++i) r.run_one(5);
    EXPECT_TRUE(fired);
}

TEST(BtReactor, BackgroundThreadRunsPostedTask) {
    Reactor r;
    r.start();

    std::atomic<bool> ran{false};
    r.post([&] { ran = true; });

    for (int i = 0; i < 200 && !ran.load(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(2));

    r.stop();
    EXPECT_TRUE(ran.load());
}
