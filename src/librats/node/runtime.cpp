#include "librats/node/runtime.h"

#include <degitx/async/thread_pool.hpp>
#include <degitx/core/assert.hpp>

#include <chrono>
#include <cstddef>
#include <utility>

namespace librats {

namespace {

// Both for blocking work only, so more than one each: a large file that is copied must not hold up
// the others, nor a name nobody answers for the next one.
constexpr std::size_t kPoolThreads = 2;
constexpr std::size_t kResolverThreads = 2;

} // namespace

Runtime::Runtime() = default;

Runtime::~Runtime() {
    stop();
}

Status Runtime::start(degitx::async::EventLoop& loop) {
    // No spinning before sleep: nothing here comes back to back.
    constexpr auto kNoSpin = std::chrono::microseconds(0);
    auto pool = degitx::async::ThreadPool::create(
        {.workers = kPoolThreads, .spin = kNoSpin, .name = "rats-pool"});
    if (!pool) {
        return std::move(pool).error().with_context("the node's thread pool");
    }
    auto resolver = degitx::async::ThreadPool::create(
        {.workers = kResolverThreads, .spin = kNoSpin, .name = "rats-dns"});
    if (!resolver) {
        return std::move(resolver).error().with_context("the node's resolver threads");
    }
    pool_ = *std::move(pool);
    resolver_ = *std::move(resolver);
    loop_ = &loop;
    return {};
}

void Runtime::stop() {
    pool_.reset();
    resolver_.reset();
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

degitx::async::ThreadPool& Runtime::resolver() const noexcept {
    DEGITX_CHECK_MSG(resolver_ != nullptr, "Runtime::resolver() while the node does not run");
    return *resolver_;
}

} // namespace librats
