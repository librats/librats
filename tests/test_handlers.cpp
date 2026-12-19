#include "librats/core/event_bus.h"
#include "librats/core/handlers.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <future>
#include <thread>
#include <vector>

using namespace librats;
using namespace std::chrono_literals;

namespace {

// Adds a handler to anything that has handlers, as attach() does for a subsystem.
template <class Register>
void as_owner(HandlerGate& gate, Register add) {
    const HandlerGate::Owner owner(gate);
    add();
}

} // namespace

TEST(HandlersTest, RunInTheOrderTheyWereAdded) {
    HandlerList<int> list;
    EXPECT_TRUE(list.empty());
    EXPECT_FALSE(list.call(0)) << "nobody to call";

    std::vector<int> seen;
    list.add([&](int n) { seen.push_back(n); });
    list.add([&](int n) { seen.push_back(n * 10); });
    EXPECT_FALSE(list.empty());
    EXPECT_TRUE(list.call(1));
    EXPECT_EQ(seen, (std::vector{1, 10}));
}

TEST(HandlersTest, RunOnlyWhileTheirGateIsOpen) {
    HandlerList<> list;
    HandlerGate gate;
    int owned = 0;
    as_owner(gate, [&] { list.add([&] { ++owned; }); });
    EXPECT_FALSE(list.call()) << "closed at first";
    gate.open();
    EXPECT_TRUE(list.call());
    gate.close();
    EXPECT_FALSE(list.call());
    gate.close(); // once more changes nothing
    gate.open();
    EXPECT_TRUE(list.call());
    EXPECT_EQ(owned, 2);
}

TEST(HandlersTest, AGateHoldsBackOnlyItsOwn) {
    HandlerList<> list;
    HandlerGate first;
    HandlerGate second;
    int of_first = 0;
    int of_second = 0;
    int of_nobody = 0;
    as_owner(first, [&] {
        list.add([&] { ++of_first; });
        as_owner(second, [&] { list.add([&] { ++of_second; }); });
        list.add([&] { ++of_first; }); // the first owner's again
    });
    list.add([&] { ++of_nobody; });
    EXPECT_EQ(HandlerGate::current(), nullptr);

    EXPECT_TRUE(list.call());
    first.open();
    list.call();
    first.close();
    second.open();
    list.call();
    EXPECT_EQ(of_first, 2);
    EXPECT_EQ(of_second, 1);
    EXPECT_EQ(of_nobody, 3);
}

TEST(HandlersTest, OfTheEventBusHaveOwnersToo) {
    struct Tick {
        int n = 0;
    };
    EventBus bus;
    HandlerGate gate;
    int owned = 0;
    int all = 0;
    as_owner(gate, [&] { bus.on<Tick>([&](const Tick& tick) { owned += tick.n; }); });
    bus.on<Tick>([&](const Tick& tick) { all += tick.n; });
    bus.emit(Tick{1});
    gate.open();
    bus.emit(Tick{10});
    gate.close();
    bus.emit(Tick{100});
    EXPECT_EQ(owned, 10);
    EXPECT_EQ(all, 111);
}

// What stop() relies on: once the gate is closed, the handler is not running either.
TEST(HandlersTest, ClosingWaitsForTheHandlerThatRuns) {
    HandlerList<> list;
    HandlerGate gate;
    std::promise<void> entered;
    std::promise<void> release;
    std::atomic<bool> ended{false};
    as_owner(gate, [&] {
        list.add([&] {
            entered.set_value();
            release.get_future().wait();
            ended = true;
        });
    });
    gate.open();

    std::thread caller([&] { list.call(); });
    entered.get_future().wait();
    std::atomic<bool> closed{false};
    std::thread closer([&] {
        gate.close();
        EXPECT_TRUE(ended);
        closed = true;
    });
    std::this_thread::sleep_for(50ms);
    EXPECT_FALSE(closed) << "the handler is still running";
    release.set_value();
    closer.join();
    caller.join();
}

// A handler may cause another event that the same subsystem listens to, also while the gate is
// being closed: the inner call is then refused, and nobody waits for anybody forever.
TEST(HandlersTest, ANestedCallDoesNotDeadlockWithClosing) {
    HandlerList<> outer;
    HandlerList<> inner;
    HandlerGate gate;
    std::promise<void> entered;
    std::atomic<bool> closing{false};
    std::atomic<int> nested{0};
    as_owner(gate, [&] {
        inner.add([&] { ++nested; });
        outer.add([&] {
            inner.call();
            entered.set_value();
            while (!closing) {
                std::this_thread::yield();
            }
            std::this_thread::sleep_for(50ms); // the gate is closed by now
            EXPECT_FALSE(inner.call());
        });
    });
    gate.open();
    std::thread caller([&] { outer.call(); });
    entered.get_future().wait();
    closing = true;
    gate.close();
    caller.join();
    EXPECT_EQ(nested, 1);
}

// Two reactors calling while the owner stops and starts: no handler runs while it is stopped.
TEST(HandlersTest, NoneRunsBehindAClosedGateUnderLoad) {
    constexpr int kRounds = 2000;
    HandlerList<> list;
    HandlerGate gate;
    std::atomic<bool> stopped{true};
    std::atomic<int> late{0};
    std::atomic<int> calls{0};
    as_owner(gate, [&] {
        list.add([&] {
            ++calls;
            if (stopped) {
                ++late;
            }
        });
    });

    std::atomic<bool> done{false};
    std::vector<std::thread> callers;
    callers.reserve(2);
    for (int i = 0; i < 2; ++i) {
        callers.emplace_back([&] {
            while (!done) {
                list.call();
            }
        });
    }
    for (int round = 0; round < kRounds; ++round) {
        stopped = false;
        const int before = calls;
        gate.open();
        while (calls == before) {
            std::this_thread::yield();
        }
        gate.close();
        stopped = true;
    }
    done = true;
    for (std::thread& caller : callers) {
        caller.join();
    }
    EXPECT_EQ(late, 0);
}
