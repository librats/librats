#include "librats/node/tasks.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/task_scope.hpp>
#include <degitx/core/assert.hpp>

#include <future>
#include <utility>

namespace librats {

namespace async = degitx::async;

struct Tasks::Scopes {
    explicit Scopes(async::EventLoop& loop) : tasks(loop), ending(loop) {}

    async::TaskScope tasks;
    async::TaskScope ending; // the task that waits for the others
};

namespace {

// Both outlive the task: the thread that started it waits for `ended`.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-reference-coroutine-parameters): see above
async::Task<void> wait_for_end(async::TaskScope& tasks, std::promise<void>& ended) {
    co_await tasks.join();
    // Told by the loop rather than here, where this very task still runs in its scope.
    tasks.loop().post([&ended] { ended.set_value(); });
}

} // namespace

Tasks::Tasks(async::EventLoop& loop) : scopes_(std::make_unique<Scopes>(loop)) {}

Tasks::~Tasks() {
    async::EventLoop& loop = scopes_->tasks.loop();
    // Not in_loop_thread(), which any thread is while the loop is yet to start.
    DEGITX_CHECK_MSG(async::EventLoop::current() != &loop,
                     "Tasks destroyed on the thread they run on");
    std::promise<void> ended;
    loop.post([scopes = scopes_.get(), &ended] {
        scopes->tasks.request_stop();
        scopes->ending.spawn(wait_for_end(scopes->tasks, ended));
    });
    ended.get_future().wait();
}

void Tasks::spawn(async::Task<void> task) {
    scopes_->tasks.loop().post([scopes = scopes_.get(), task = std::move(task)]() mutable {
        scopes->tasks.spawn(std::move(task));
    });
}

} // namespace librats
