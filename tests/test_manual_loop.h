#pragma once

// A node's Runtime without the node, by a clock that a test sets by hand.
//
//     ManualLoop loop;
//     ASSERT_OK(loop.start());
//     NodeContext context{network, events, services, loop.runtime};
//     subsystem.attach(context);
//     ASSERT_OK(subsystem.start());
//     loop.settle();          // what it does at once is done
//     loop.advance(5s);       // and what it does within the next five seconds

#include "librats/node/runtime.h"

#include <degitx/async/clock.hpp>
#include <degitx/async/event_loop.hpp>
#include <degitx/async/loop_thread.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <functional>
#include <future>
#include <memory>

#include "test_status.h"

namespace librats::test {

class ManualLoop {
public:
    ManualLoop() = default;
    ManualLoop(const ManualLoop&) = delete;
    ManualLoop& operator=(const ManualLoop&) = delete;
    ~ManualLoop() {
        runtime.stop();
        EXPECT_OK(thread_->stop());
    }

    Status start() {
        if (Status started = thread_->start(); !started) {
            return started;
        }
        return runtime.start(thread_->loop());
    }

    // Waits until the loop has done all there is to do at this time: every timer that is due, and
    // what followed from it.
    void settle() {
        std::promise<void> settled;
        degitx::async::Timer due;
        degitx::async::EventLoop& loop = thread_->loop();
        std::function<void(int)> turn = [&](int left) {
            if (left == 0) {
                settled.set_value();
            } else {
                loop.post([&turn, left] { turn(left - 1); });
            }
        };
        loop.post([&] { due = loop.add_timer(std::chrono::seconds(0), [&] { turn(10); }); });
        settled.get_future().wait();
        // The last turn is over before its functions are gone.
        std::promise<void> over;
        loop.post([&] {
            due = {};
            over.set_value();
        });
        over.get_future().wait();
    }

    // At once: a task that waits several times on the way sees only the end.
    void advance(std::chrono::milliseconds time) {
        clock_.advance(time);
        settle();
    }

private:
    degitx::async::ManualClock clock_;
    std::unique_ptr<degitx::async::LoopThread> thread_ =
        degitx::async::LoopThread::create({.loop = {.clock = &clock_}}).value();

public:
    Runtime runtime; // last: it goes before the loop
};

} // namespace librats::test
