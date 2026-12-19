#pragma once

// Tasks: the coroutines a subsystem runs on an event loop, handled from outside that loop.
//
//   std::optional<Tasks> tasks_;                  // declared last: it goes first
//
//   tasks_.emplace(runtime_->loop());             // start()
//   tasks_->spawn(ping_peers());
//   tasks_.reset();                               // stop(): nothing of them runs any more
//
//   async::Task<void> PingService::ping_peers() {
//       while (co_await async::sleep_for(interval_)) {   // an error once cancelled
//           ...
//       }
//   }
//
// A degitx::async::TaskScope whose owner lives on another thread. A task that has work of its own
// to run side by side uses a TaskScope directly.

#include "librats/util/rats_export.h"

#include <degitx/async/task.hpp>

#include <memory>

namespace degitx::async {
class EventLoop;
} // namespace degitx::async

namespace librats {

class RATS_API Tasks {
public:
    explicit Tasks(degitx::async::EventLoop& loop);

    Tasks(const Tasks&) = delete;
    Tasks& operator=(const Tasks&) = delete;
    Tasks(Tasks&&) = delete;
    Tasks& operator=(Tasks&&) = delete;

    // Cancels the tasks and waits until every one has ended. The loop must be running, and on
    // another thread than this one.
    ~Tasks();

    // Starts `task` on the loop. Any thread.
    void spawn(degitx::async::Task<void> task);

private:
    struct Scopes;
    std::unique_ptr<Scopes> scopes_;
};

} // namespace librats
