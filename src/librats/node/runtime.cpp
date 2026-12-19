#include "librats/node/runtime.h"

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

Status Runtime::start(degitx::async::EventLoop& loop) {
    // No spinning before sleep: nothing here comes back to back.
    auto pool = degitx::async::ThreadPool::create(
        {.workers = kPoolThreads, .spin = std::chrono::microseconds(0), .name = "rats-pool"});
    if (!pool) {
        return std::move(pool).error().with_context("the node's thread pool");
    }
    pool_ = *std::move(pool);
    loop_ = &loop;
    return {};
}

void Runtime::stop() {
    pool_.reset();
    loop_ = nullptr;
}

degitx::async::EventLoop& Runtime::loop() const noexcept {
    DEGITX_CHECK_MSG(loop_ != nullptr, "Runtime::loop() while the node does not run");
    return *loop_;
}

degitx::async::ThreadPool& Runtime::pool() const noexcept {
    DEGITX_CHECK_MSG(pool_ != nullptr, "Runtime::pool() while the node does not run");
    return *pool_;
}

} // namespace librats
