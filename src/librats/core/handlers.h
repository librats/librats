#pragma once

// Lists of handlers, and the gate that keeps a stopped subsystem's handlers from running.
//
// Nobody who registers a handler sees any of this: `network.on_peer_connected(...)` is all a
// subsystem writes, in attach(). The node remembers whose handler that is, and calls it only while
// that subsystem runs.

#include "librats/util/rats_export.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <utility>
#include <vector>

namespace librats {

// Lets the handlers of one subsystem run, or not. Closed at first.
//
// What is registered while an Owner exists belongs to that Owner's gate:
//
//   {
//       const HandlerGate::Owner owner(gate);
//       subsystem.attach(ctx);
//   }
//   gate.open();     // its handlers run from here on
//   gate.close();    // and from here on none does, not even one that had begun
//   subsystem.stop();
class RATS_API HandlerGate {
public:
    HandlerGate() = default;
    HandlerGate(const HandlerGate&) = delete;
    HandlerGate& operator=(const HandlerGate&) = delete;
    HandlerGate(HandlerGate&&) = delete;
    HandlerGate& operator=(HandlerGate&&) = delete;
    ~HandlerGate() = default;

    void open() noexcept;

    // Waits for the handlers that are running. So not from one of them, and not with a lock held
    // that one of them takes.
    void close() noexcept;

    // Makes `gate` the one new handlers belong to, on this thread and for as long as it exists.
    class RATS_API Owner {
    public:
        explicit Owner(HandlerGate& gate) noexcept;
        ~Owner();
        Owner(const Owner&) = delete;
        Owner& operator=(const Owner&) = delete;
        Owner(Owner&&) = delete;
        Owner& operator=(Owner&&) = delete;

    private:
        HandlerGate* previous_;
    };

    // The gate a handler registered now belongs to; null for one of the application's, which runs
    // whenever there is something to tell it.
    [[nodiscard]] static HandlerGate* current() noexcept;

    // One pass of a handler through a gate; false if the gate is closed.
    class Pass {
    public:
        explicit Pass(HandlerGate* gate) noexcept
            : gate_(gate != nullptr && gate->enter() ? gate : nullptr),
              allowed_(gate == nullptr || gate_ != nullptr) {}
        ~Pass() {
            if (gate_ != nullptr) {
                gate_->leave();
            }
        }
        Pass(const Pass&) = delete;
        Pass& operator=(const Pass&) = delete;
        Pass(Pass&&) = delete;
        Pass& operator=(Pass&&) = delete;

        explicit operator bool() const noexcept { return allowed_; }

    private:
        HandlerGate* gate_;
        bool allowed_;
    };

private:
    static constexpr std::uint32_t kClosed = 0x8000'0000; // the other bits count those inside

    bool enter() noexcept;
    void leave() noexcept;

    std::atomic<std::uint32_t> state_{kClosed};
};

// The handlers of one kind of event, called with `Args`.
//
// Thread-safety: call() may run on several threads at once; add() must not run together with
// call() or another add().
template <class... Args>
class HandlerList {
public:
    using Handler = std::function<void(Args...)>;

    void add(Handler handler) {
        entries_.push_back({.handler = std::move(handler), .gate = HandlerGate::current()});
    }

    // Calls the handlers in the order they were added; whether one ran.
    bool call(Args... args) const {
        bool called = false;
        for (const Entry& entry : entries_) {
            if (const HandlerGate::Pass pass(entry.gate); pass) {
                entry.handler(args...);
                called = true;
            }
        }
        return called;
    }

    [[nodiscard]] bool empty() const noexcept { return entries_.empty(); }

private:
    struct Entry {
        Handler handler;
        HandlerGate* gate = nullptr; // outlives the list's last call
    };

    std::vector<Entry> entries_;
};

} // namespace librats
