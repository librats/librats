#include "librats/node/runtime.h"

#include "librats/core/log.h"

#include <degitx/async/loop_thread.hpp>
#include <degitx/async/thread_pool.hpp>
#include <degitx/core/assert.hpp>

#include <chrono>
#include <cstddef>
#include <utility>

namespace librats {

namespace {

// Blocking work only, so more than one: a slow name lookup must not hold up a file.
constexpr std::size_t kPoolThreads = 2;

} // namespace

Runtime::Runtime() = default;

Runtime::~Runtime() {
    stop();
}

Status Runtime::start() {
    auto loop = degitx::async::LoopThread::create({.name = "rats-control"});
    if (!loop) {
        return std::move(loop).error().with_context("the node's event loop");
    }
    // No spinning before sleep: nothing here comes back to back.
    auto pool = degitx::async::ThreadPool::create(
        {.workers = kPoolThreads, .spin = std::chrono::microseconds(0), .name = "rats-pool"});
    if (!pool) {
        return std::move(pool).error().with_context("the node's thread pool");
    }
    if (Status started = (*loop)->start(); !started) {
        return std::move(started).error().with_context("the node's event loop");
    }
    loop_ = std::move(*loop);
    pool_ = std::move(*pool);
    return {};
}

void Runtime::stop() {
    if (!loop_) {
        return;
    }
    if (const Status stopped = loop_->stop(); !stopped) {
        DEGITX_LOG_ERROR(kLogNode, "The node's event loop ended early: {}",
                         stopped.error().message());
    }
    pool_.reset(); // before the loop: its last tasks may still post there
    loop_.reset();
}

degitx::async::EventLoop& Runtime::loop() const noexcept {
    DEGITX_CHECK_MSG(loop_ != nullptr, "Runtime::loop() while the node does not run");
    return loop_->loop();
}

degitx::async::ThreadPool& Runtime::pool() const noexcept {
    DEGITX_CHECK_MSG(pool_ != nullptr, "Runtime::pool() while the node does not run");
    return *pool_;
}

} // namespace librats
