#pragma once

// bittorrent::Reactor: the event loop of the BitTorrent stack, on a thread of its own.
//
// BitTorrent peers speak a plaintext protocol that has nothing to do with the node's mesh, and
// their traffic is bulk, so they do not share the loop of the node's connections. One thread owns
// the loop and with it all protocol state (peers, pickers, torrents), so none of that needs a lock.
// Other threads reach in only through post(); everything else belongs to the loop's thread, or to
// the owner while the loop is not running.
//
// A thin layer over degitx::async::EventLoop, for code that names sockets by descriptor and timers
// by id.

#include "librats/core/io_events.h"
#include "librats/core/result.h"
#include "librats/core/socket.h"
#include "librats/core/types.h"
#include "librats/util/rats_export.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/loop_thread.hpp>

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <unordered_map>

namespace librats::bittorrent {

using degitx::async::Interest;

class RATS_API Reactor {
public:
    using Task = std::function<void()>;
    using IoCallback = std::function<void(IoEvents events)>;

    Reactor();
    Reactor(const Reactor&) = delete;
    Reactor& operator=(const Reactor&) = delete;
    Reactor(Reactor&&) = delete;
    Reactor& operator=(Reactor&&) = delete;
    ~Reactor();

    // Whether there is a loop at all: the system may have had no descriptor for one. Nothing else
    // may be called if not.
    [[nodiscard]] Status status() const;

    // Runs the loop on a thread of its own until stop(), which first runs what was posted before
    // it. Both may be called again.
    void start();
    void stop();
    // One iteration on the calling thread: waits up to `timeout_ms`, then runs what is due. For
    // tests, instead of start().
    void run_one(int timeout_ms);

    [[nodiscard]] bool running() const noexcept { return running_.load(); }
    [[nodiscard]] bool on_reactor_thread() const noexcept;

    // Runs `task` on the loop's thread. From any thread.
    void post(Task task);

    // Calls `callback` while `socket` is ready for `interest`. remove() it before closing it, also
    // from inside the callback. False if the system refuses.
    bool add(socket_t socket, Interest interest, IoCallback callback);
    bool modify(socket_t socket, Interest interest);
    void remove(socket_t socket);

    // Runs `callback` once, after `delay`. cancel() is safe for a timer that has run.
    TimerId schedule(std::chrono::milliseconds delay, Task callback);
    void cancel(TimerId id);

private:
    Status status_;
    std::unique_ptr<degitx::async::LoopThread> thread_; // before what is registered with its loop
    std::unordered_map<socket_t, degitx::async::Watch> watches_;
    std::unordered_map<TimerId, degitx::async::Timer> timers_;
    TimerId last_timer_ = kInvalidTimerId;
    std::atomic<bool> running_{false};
};

} // namespace librats::bittorrent
