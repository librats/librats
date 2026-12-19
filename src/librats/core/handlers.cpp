#include "librats/core/handlers.h"

namespace librats {

namespace {

// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): set and reset by Owner
thread_local HandlerGate* current_gate = nullptr;

} // namespace

HandlerGate::Owner::Owner(HandlerGate& gate) noexcept : previous_(current_gate) {
    current_gate = &gate;
}

HandlerGate::Owner::~Owner() {
    current_gate = previous_;
}

HandlerGate* HandlerGate::current() noexcept {
    return current_gate;
}

void HandlerGate::open() noexcept {
    state_.fetch_and(~kClosed, std::memory_order_release);
}

void HandlerGate::close() noexcept {
    std::uint32_t state = state_.fetch_or(kClosed, std::memory_order_acq_rel) | kClosed;
    while (state != kClosed) {
        state_.wait(state, std::memory_order_acquire);
        state = state_.load(std::memory_order_acquire);
    }
}

bool HandlerGate::enter() noexcept {
    // Counted before looking: a close() either waits for this call, or makes it turn back.
    if ((state_.fetch_add(1, std::memory_order_acq_rel) & kClosed) == 0) {
        return true;
    }
    leave();
    return false;
}

void HandlerGate::leave() noexcept {
    if (state_.fetch_sub(1, std::memory_order_acq_rel) == (kClosed | 1U)) {
        state_.notify_all();
    }
}

} // namespace librats
