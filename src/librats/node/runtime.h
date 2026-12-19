#pragma once

// Runtime: the threads a node shares with its subsystems.
//
//   control loop   the event loop of the node's first reactor, for the light work: timers,
//                  protocols made of waits, sockets with little traffic. The connections live on it
//                  too, so nothing on it may block.
//   pool           a few threads for what does block: files, name lookups.
//
//   void Announcer::attach(NodeContext& ctx) { runtime_ = &ctx.runtime; }
//   Status Announcer::start() {
//       tasks_.emplace(runtime_->loop());       // node/tasks.h
//       tasks_->spawn(announce());              // an async::Task<void>
//       return {};
//   }
//   void Announcer::stop() { tasks_.reset(); }  // cancels it, and waits until it has ended
//
// The Runtime is there for the node's life, its loop and pool for one run of the node: a subsystem
// asks for them anew in each start(). They run by then, so only post() and Tasks reach the loop.
// Whatever a subsystem put on it must be gone when its stop() returns.

#include "librats/core/result.h"
#include "librats/util/rats_export.h"

#include <memory>

namespace degitx::async {
class EventLoop;
class ThreadPool;
} // namespace degitx::async

namespace librats {

class RATS_API Runtime {
public:
    Runtime();
    Runtime(const Runtime&) = delete;
    Runtime& operator=(const Runtime&) = delete;
    Runtime(Runtime&&) = delete;
    Runtime& operator=(Runtime&&) = delete;
    ~Runtime(); // stops it

    // For the node, around each of its runs: `loop` is the one the subsystems share, and outlives
    // the run. start() fails when the system has no thread to give. stop() waits for what was
    // submitted to the pool.
    [[nodiscard]] Status start(degitx::async::EventLoop& loop);
    void stop();

    // While it runs.
    [[nodiscard]] degitx::async::EventLoop& loop() const noexcept;
    [[nodiscard]] degitx::async::ThreadPool& pool() const noexcept;

private:
    degitx::async::EventLoop* loop_ = nullptr;
    std::unique_ptr<degitx::async::ThreadPool> pool_;
};

} // namespace librats
