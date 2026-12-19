#include "librats/bittorrent/reactor.h"

#include "librats/core/log.h"

#include <utility>

namespace librats::bittorrent {

namespace async = degitx::async;

Reactor::Reactor() {
    auto thread = async::LoopThread::create({.name = "rats-torrent"});
    if (thread) {
        thread_ = *std::move(thread);
    } else {
        status_ = std::move(thread).error().with_context("the BitTorrent event loop");
    }
}

Reactor::~Reactor() {
    stop();
}

Status Reactor::status() const {
    return status_;
}

void Reactor::start() {
    if (running_.exchange(true)) {
        return;
    }
    if (const Status started = thread_->start(); !started) {
        running_.store(false);
        DEGITX_LOG_ERROR(kLogBtClient, "{}", started.error().message());
    }
}

void Reactor::stop() {
    if (!running_.load()) {
        return;
    }
    if (const Status ended = thread_->stop(); !ended) {
        DEGITX_LOG_ERROR(kLogBtClient, "The BitTorrent loop ended early: {}",
                         ended.error().message());
    }
    running_.store(false);
    // Whoever saw it running and posted a moment too late may be waiting for the answer.
    run_one(0);
}

void Reactor::run_one(int timeout_ms) {
    if (const auto ran = thread_->loop().run_once(std::chrono::milliseconds(timeout_ms)); !ran) {
        DEGITX_LOG_ERROR(kLogBtClient, "{}", ran.error().message());
    }
}

bool Reactor::on_reactor_thread() const noexcept {
    return thread_ && async::EventLoop::current() == &thread_->loop();
}

void Reactor::post(Task task) {
    // Behind a pointer: a std::function does not fit into a loop's task everywhere.
    thread_->loop().post([task = std::make_unique<Task>(std::move(task))] { (*task)(); });
}

bool Reactor::add(socket_t socket, Interest interest, IoCallback callback) {
    auto watch =
        thread_->loop().watch(static_cast<async::SocketHandle>(socket), interest,
                              [callback = std::make_unique<IoCallback>(std::move(callback))](
                                  IoEvents events) { (*callback)(events); });
    if (!watch) {
        DEGITX_LOG_WARN(kLogBtClient, "{}", watch.error().message());
        return false;
    }
    watches_[socket] = *std::move(watch);
    return true;
}

bool Reactor::modify(socket_t socket, Interest interest) {
    const auto it = watches_.find(socket);
    return it != watches_.end() && it->second.set_interest(interest).has_value();
}

void Reactor::remove(socket_t socket) {
    watches_.erase(socket); // a callback that does this itself is kept until it returns
}

TimerId Reactor::schedule(std::chrono::milliseconds delay, Task callback) {
    const TimerId id = ++last_timer_;
    timers_[id] = thread_->loop().add_timer(
        delay, [this, id, callback = std::make_unique<Task>(std::move(callback))] {
            timers_.erase(id);
            (*callback)();
        });
    return id;
}

void Reactor::cancel(TimerId id) {
    timers_.erase(id);
}

} // namespace librats::bittorrent
