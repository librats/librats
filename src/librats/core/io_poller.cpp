#include "librats/core/io_poller.h"
#include "librats/util/logger.h"

#include <cstring>
#include <algorithm>
#include <mutex>
#include <set>

//=============================================================================
// Platform detection
//=============================================================================

#if defined(__linux__)
    #define POLLER_USE_EPOLL 1
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    #define POLLER_USE_KQUEUE 1
#elif defined(_WIN32)
    #define POLLER_USE_IOCP 1
#else
    // Fallback: use poll() on other POSIX systems
    #define POLLER_USE_POLL 1
#endif

//=============================================================================
// Platform includes
//=============================================================================

#if defined(POLLER_USE_EPOLL)
    #include <sys/epoll.h>
    #include <unistd.h>
    #include <errno.h>
#elif defined(POLLER_USE_KQUEUE)
    #include <sys/types.h>
    #include <sys/event.h>
    #include <sys/time.h>
    #include <unistd.h>
    #include <errno.h>
#elif defined(POLLER_USE_IOCP)
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <chrono>
    #include <cstdio>
    #include <limits>
    #include <memory>
    #include <mutex>
    #include <unordered_map>
    #include <vector>
#elif defined(POLLER_USE_POLL)
    #include <poll.h>
    #include <errno.h>
#endif

// Logging macros
#define LOG_POLLER_DEBUG(msg) LOG_DEBUG("IOPoller", msg)
#define LOG_POLLER_INFO(msg)  LOG_INFO("IOPoller", msg)
#define LOG_POLLER_WARN(msg)  LOG_WARN("IOPoller", msg)
#define LOG_POLLER_ERROR(msg) LOG_ERROR("IOPoller", msg)

namespace librats {

//=============================================================================
// Linux: epoll implementation
//=============================================================================

#if defined(POLLER_USE_EPOLL)

class EpollPoller final : public IOPoller {
public:
    EpollPoller() {
        epfd_ = epoll_create1(EPOLL_CLOEXEC);
        if (epfd_ < 0) {
            LOG_POLLER_ERROR("epoll_create1 failed: " + std::string(strerror(errno)));
        } else {
            LOG_POLLER_DEBUG("Created epoll instance (fd=" + std::to_string(epfd_) + ")");
        }
    }
    
    ~EpollPoller() override {
        if (epfd_ >= 0) {
            ::close(epfd_);
        }
    }
    
    bool add(socket_t fd, uint32_t events) override {
        struct epoll_event ev;
        std::memset(&ev, 0, sizeof(ev));
        ev.data.fd = fd;
        ev.events = to_epoll_events(events);
        
        if (epoll_ctl(epfd_, EPOLL_CTL_ADD, fd, &ev) < 0) {
            LOG_POLLER_ERROR("epoll_ctl ADD failed for fd " + std::to_string(fd) + 
                            ": " + std::string(strerror(errno)));
            return false;
        }
        return true;
    }
    
    bool modify(socket_t fd, uint32_t events) override {
        struct epoll_event ev;
        std::memset(&ev, 0, sizeof(ev));
        ev.data.fd = fd;
        ev.events = to_epoll_events(events);
        
        if (epoll_ctl(epfd_, EPOLL_CTL_MOD, fd, &ev) < 0) {
            // ENOENT is expected during disconnect races —
            // another thread removed the fd between lookup and modify
            if (errno == ENOENT) {
                LOG_POLLER_DEBUG("epoll_ctl MOD: fd " + std::to_string(fd) + 
                                " already removed (race with disconnect)");
                return false;
            }
            LOG_POLLER_ERROR("epoll_ctl MOD failed for fd " + std::to_string(fd) + 
                            ": " + std::string(strerror(errno)));
            return false;
        }
        return true;
    }
    
    bool remove(socket_t fd) override {
        if (epoll_ctl(epfd_, EPOLL_CTL_DEL, fd, nullptr) < 0) {
            // ENOENT is expected if fd was already closed/removed
            if (errno != ENOENT) {
                LOG_POLLER_ERROR("epoll_ctl DEL failed for fd " + std::to_string(fd) + 
                                ": " + std::string(strerror(errno)));
            }
            return false;
        }
        return true;
    }
    
    int wait(PollResult* results, int max_results, int timeout_ms) override {
        // At most kMaxBatch per call: epoll is level-triggered here, so whatever is
        // left over is reported again by the next wait().
        constexpr int kMaxBatch = 256;
        struct epoll_event events[kMaxBatch];

        int n = epoll_wait(epfd_, events, (std::min)(max_results, kMaxBatch), timeout_ms);
        
        if (n < 0) {
            if (errno != EINTR) {
                LOG_POLLER_ERROR("epoll_wait failed: " + std::string(strerror(errno)));
            }
            return -1;
        }
        
        for (int i = 0; i < n; ++i) {
            results[i].fd = static_cast<socket_t>(events[i].data.fd);
            results[i].events = from_epoll_events(events[i].events);
        }
        
        return n;
    }
    
    const char* name() const override { return "epoll"; }
    
private:
    int epfd_ = -1;
    
    static uint32_t to_epoll_events(uint32_t flags) {
        uint32_t e = 0;
        if (flags & PollIn)  e |= EPOLLIN;
        if (flags & PollOut) e |= EPOLLOUT;
        // EPOLLERR and EPOLLHUP are always reported, no need to set
        return e;
    }
    
    static uint32_t from_epoll_events(uint32_t epoll_events) {
        uint32_t flags = 0;
        if (epoll_events & EPOLLIN)  flags |= PollIn;
        if (epoll_events & EPOLLOUT) flags |= PollOut;
        if (epoll_events & EPOLLERR) flags |= PollErr;
        if (epoll_events & EPOLLHUP) flags |= PollHup;
        return flags;
    }
};

#endif // POLLER_USE_EPOLL

//=============================================================================
// macOS/BSD: kqueue implementation
//=============================================================================

#if defined(POLLER_USE_KQUEUE)

class KqueuePoller final : public IOPoller {
public:
    KqueuePoller() {
        kqfd_ = kqueue();
        if (kqfd_ < 0) {
            LOG_POLLER_ERROR("kqueue() failed: " + std::string(strerror(errno)));
        } else {
            LOG_POLLER_DEBUG("Created kqueue instance (fd=" + std::to_string(kqfd_) + ")");
        }
    }
    
    ~KqueuePoller() override {
        if (kqfd_ >= 0) {
            ::close(kqfd_);
        }
    }
    
    bool add(socket_t fd, uint32_t events) override {
        std::lock_guard<std::mutex> lock(mutex_);
        // Already registered — answer as epoll does (EEXIST → false) rather than
        // quietly re-arming under the caller. A second add is a caller bug, and
        // the backends have to agree on what it does; see IocpPoller::add().
        if (registered_.find(fd) != registered_.end()) return false;
        if (!apply_changes(fd, events, EV_ADD | EV_CLEAR))
            return false;
        registered_.insert(fd);
        return true;
    }

    bool modify(socket_t fd, uint32_t events) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (registered_.find(fd) == registered_.end()) return false;

        // kqueue: adding a filter that already exists replaces it.
        // We also need to delete filters that are no longer wanted.
        struct kevent changes[4];
        int nchanges = 0;
        
        if (events & PollIn) {
            EV_SET(&changes[nchanges++], fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, nullptr);
        } else {
            EV_SET(&changes[nchanges++], fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
        }
        
        if (events & PollOut) {
            EV_SET(&changes[nchanges++], fd, EVFILT_WRITE, EV_ADD | EV_CLEAR, 0, 0, nullptr);
        } else {
            EV_SET(&changes[nchanges++], fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
        }
        
        // Apply changes (ignore ENOENT errors from deleting non-existent filters)
        int ret = kevent(kqfd_, changes, nchanges, nullptr, 0, nullptr);
        if (ret < 0 && errno != ENOENT) {
            LOG_POLLER_ERROR("kevent modify failed for fd " + std::to_string(fd) + 
                            ": " + std::string(strerror(errno)));
            return false;
        }
        return true;
    }
    
    bool remove(socket_t fd) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (registered_.erase(fd) == 0) return false;

        struct kevent changes[2];
        // Delete both read and write filters. Ignore errors (filter may not exist).
        EV_SET(&changes[0], fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
        EV_SET(&changes[1], fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
        kevent(kqfd_, changes, 2, nullptr, 0, nullptr);
        return true;
    }
    
    int wait(PollResult* results, int max_results, int timeout_ms) override {
        struct timespec ts;
        struct timespec* ts_ptr = nullptr;
        
        if (timeout_ms >= 0) {
            ts.tv_sec = timeout_ms / 1000;
            ts.tv_nsec = (timeout_ms % 1000) * 1000000L;
            ts_ptr = &ts;
        }
        
        // kqueue may return separate events for read and write on the same fd.
        // We fetch at most max_results raw events — after merging we may get
        // fewer results, but we never lose events (un-fetched events stay in
        // the kqueue for the next call).  Fetching more than max_results would
        // risk silently discarding events with EV_CLEAR (edge-triggered).
        constexpr int kMaxBatch = 256;
        struct kevent kevents[kMaxBatch];
        int kevents_size = (std::min)(max_results, kMaxBatch);
        
        int n = kevent(kqfd_, nullptr, 0, kevents, kevents_size, ts_ptr);
        
        if (n < 0) {
            if (errno != EINTR) {
                LOG_POLLER_ERROR("kevent wait failed: " + std::string(strerror(errno)));
            }
            return -1;
        }
        
        // Merge events for the same fd
        int count = 0;
        for (int i = 0; i < n && count < max_results; ++i) {
            socket_t fd = static_cast<socket_t>(kevents[i].ident);
            uint32_t flags = 0;
            
            if (kevents[i].filter == EVFILT_READ) {
                flags |= PollIn;
                if (kevents[i].flags & EV_EOF) flags |= PollHup;
            }
            if (kevents[i].filter == EVFILT_WRITE) {
                flags |= PollOut;
                // The socket can send no more: reset, or a connect that failed —
                // which kqueue reports as nothing but this write event. Without
                // the hang-up it would read as a completed connect, where epoll
                // says EPOLLERR|EPOLLHUP and AFD its connect-fail event.
                if (kevents[i].flags & EV_EOF) flags |= PollHup;
            }
            // With EV_EOF, fflags carries the socket's pending error (ECONNREFUSED,
            // ECONNRESET, ...), if it has one.
            if ((kevents[i].flags & EV_EOF) && kevents[i].fflags != 0) {
                flags |= PollErr;
            }
            if (kevents[i].flags & EV_ERROR) {
                flags |= PollErr;
            }
            
            // Check if we already have an entry for this fd
            bool merged = false;
            for (int j = 0; j < count; ++j) {
                if (results[j].fd == fd) {
                    results[j].events |= flags;
                    merged = true;
                    break;
                }
            }
            
            if (!merged) {
                results[count].fd = fd;
                results[count].events = flags;
                ++count;
            }
        }
        
        return count;
    }
    
    const char* name() const override { return "kqueue"; }
    
private:
    int kqfd_ = -1;
    /// Guards registered_ only. wait() never touches it, so the event loop is
    /// never blocked by a control call — but add/modify/remove are documented as
    /// callable from any thread (io_poller.h), and the concurrency tests take that
    /// literally, so the set itself has to be safe against concurrent mutation.
    std::mutex mutex_;
    std::set<socket_t> registered_;  ///< Track registered fds

    bool apply_changes(socket_t fd, uint32_t events, uint16_t kq_flags) {
        struct kevent changes[2];
        int nchanges = 0;
        
        if (events & PollIn) {
            EV_SET(&changes[nchanges++], fd, EVFILT_READ, kq_flags, 0, 0, nullptr);
        }
        if (events & PollOut) {
            EV_SET(&changes[nchanges++], fd, EVFILT_WRITE, kq_flags, 0, 0, nullptr);
        }
        
        if (nchanges == 0) return true;
        
        if (kevent(kqfd_, changes, nchanges, nullptr, 0, nullptr) < 0) {
            LOG_POLLER_ERROR("kevent add/modify failed for fd " + std::to_string(fd) + 
                            ": " + std::string(strerror(errno)));
            return false;
        }
        return true;
    }
};

#endif // POLLER_USE_KQUEUE

//=============================================================================
// Windows: IOCP + AFD poll implementation
//=============================================================================
//
// IOCP reports completions, not readiness, so a reactor on top of it needs an
// operation that completes exactly when a socket becomes ready — and Winsock has
// none that is honest about it. The zero-byte WSASend this backend used to arm for
// write interest completes at once whatever the send buffer holds: measured,
// a full buffer was reported writable hundreds of thousands of times a second,
// and a reactor driving a TCP connection that outruns its path (every bulk
// transfer) spun a core for as long as the transfer lasted.
//
// What the AFD driver underneath Winsock offers is the real thing: IOCTL_AFD_POLL,
// a poll request that completes when any of the events it names holds — at once
// if one already does. libuv, mio (tokio) and wepoll all rest on it. It is not in
// the SDK documentation, but it has been stable since Vista and is the very
// mechanism WSAPoll and select are built on. One request per socket covers read,
// write, accept, connect, hang-up and reset alike, on stream, datagram, listen and
// connecting sockets — which is also what retired the rest of the old backend: no
// WSAPoll mode for listen/connecting sockets, no readiness thread to wake GQCS for
// them, no MSG_PEEK probe for datagrams, no demotion when arming failed.
//
// Requests are issued on helper handles opened on \Device\Afd, each associated
// with the completion port, rather than on the sockets themselves: a socket then
// never has to be associated with this port (a socket can be associated with one
// port for life, and a reactor that restarts builds a new one), and cancelling one
// request touches nothing else. Like wepoll and mio, a helper carries at most
// kGroupSize sockets.
//
// The request is one-shot. A completion is handed to the caller and the socket is
// polled again at the top of the NEXT wait(), once the caller has acted on it —
// polled at once, it would find the data that triggered it still unread and
// complete again for nothing (one wasted wakeup per burst; measured on the old
// backend at 2.00 reports per message where 1.00 is achievable). Re-polled after,
// it reports what still holds, which makes the backend level-triggered like epoll.
//
// Memory safety: a request writes its status block and poll info until its
// completion is dequeued, so a socket's state is freed only after that — removed
// sockets are kept in all_states_ until their cancelled request has drained.
//=============================================================================

#if defined(POLLER_USE_IOCP)

#ifndef SIO_BASE_HANDLE
#define SIO_BASE_HANDLE _WSAIOR(IOC_WS2, 34)
#endif

namespace {

// ── The slice of the NT and AFD interfaces this needs ───────────────────────
//
// Declared here rather than taken from <winternl.h>, which is not in every
// toolchain's headers and defines a different subset in each that has it.

using NtStatus = LONG;
constexpr NtStatus kStatusSuccess   = 0;
constexpr NtStatus kStatusPending   = 0x00000103;
constexpr NtStatus kStatusCancelled = static_cast<NtStatus>(0xC0000120);

struct NtIoStatusBlock {
    union {
        NtStatus Status;
        PVOID    Pointer;
    };
    ULONG_PTR Information;
};

struct NtUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
};

struct NtObjectAttributes {
    ULONG            Length;
    HANDLE           RootDirectory;
    NtUnicodeString* ObjectName;
    ULONG            Attributes;
    PVOID            SecurityDescriptor;
    PVOID            SecurityQualityOfService;
};

constexpr ULONG kFileOpen     = 1;            ///< NtCreateFile disposition FILE_OPEN
constexpr ULONG kIoctlAfdPoll = 0x00012024;

constexpr ULONG kAfdPollReceive     = 0x0001;
constexpr ULONG kAfdPollSend        = 0x0004;
constexpr ULONG kAfdPollDisconnect  = 0x0008;  ///< the peer's FIN
constexpr ULONG kAfdPollAbort       = 0x0010;  ///< reset
constexpr ULONG kAfdPollLocalClose  = 0x0020;  ///< the socket was closed under the request
constexpr ULONG kAfdPollAccept      = 0x0080;
constexpr ULONG kAfdPollConnectFail = 0x0100;

struct AfdPollHandleInfo {
    HANDLE   Handle;
    ULONG    Events;
    NtStatus Status;
};

struct AfdPollInfo {
    LARGE_INTEGER     Timeout;
    ULONG             NumberOfHandles;
    ULONG             Exclusive;
    AfdPollHandleInfo Handles[1];
};

using NtCreateFileFn = NtStatus(NTAPI*)(PHANDLE, ACCESS_MASK, NtObjectAttributes*, NtIoStatusBlock*,
                                        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
using NtDeviceIoControlFileFn = NtStatus(NTAPI*)(HANDLE, HANDLE, PVOID, PVOID, NtIoStatusBlock*, ULONG,
                                                 PVOID, ULONG, PVOID, ULONG);

struct NtApi {
    NtCreateFileFn          create_file       = nullptr;
    NtDeviceIoControlFileFn device_io_control = nullptr;
    bool ok() const noexcept { return create_file && device_io_control; }
};

/// ntdll is mapped into every process; looked up by name so no import library is
/// needed on any toolchain.
const NtApi& nt_api() {
    static const NtApi api = [] {
        NtApi a;
        if (HMODULE ntdll = GetModuleHandleW(L"ntdll.dll")) {
            // Through void(*)(): the one function pointer type a cast from FARPROC
            // does not draw -Wcast-function-type for.
            a.create_file = reinterpret_cast<NtCreateFileFn>(
                reinterpret_cast<void (*)()>(GetProcAddress(ntdll, "NtCreateFile")));
            a.device_io_control = reinterpret_cast<NtDeviceIoControlFileFn>(
                reinterpret_cast<void (*)()>(GetProcAddress(ntdll, "NtDeviceIoControlFile")));
        }
        return a;
    }();
    return api;
}

/// A handle on the AFD driver, associated with `iocp`, for issuing poll requests
/// on. nullptr when the driver cannot be opened.
HANDLE open_afd_helper(HANDLE iocp) {
    const NtApi& api = nt_api();
    if (!api.ok()) return nullptr;

    // Any name under \Device\Afd opens the driver; the suffix only labels it.
    static wchar_t name[] = L"\\Device\\Afd\\Librats";
    NtUnicodeString path{static_cast<USHORT>(sizeof(name) - sizeof(wchar_t)),
                         static_cast<USHORT>(sizeof(name)), name};
    NtObjectAttributes attributes{sizeof(NtObjectAttributes), nullptr, &path, 0, nullptr, nullptr};

    HANDLE          helper = nullptr;
    NtIoStatusBlock iosb{};
    const NtStatus  status = api.create_file(&helper, SYNCHRONIZE, &attributes, &iosb, nullptr, 0,
                                             FILE_SHARE_READ | FILE_SHARE_WRITE, kFileOpen, 0,
                                             nullptr, 0);
    if (status != kStatusSuccess) {
        LOG_POLLER_ERROR("Opening the AFD driver failed (NTSTATUS 0x" +
                         [](unsigned long v) {
                             char buf[16];
                             std::snprintf(buf, sizeof buf, "%08lx", v);
                             return std::string(buf);
                         }(static_cast<unsigned long>(status)) + ")");
        return nullptr;
    }
    if (!CreateIoCompletionPort(helper, iocp, 0, 0)) {
        LOG_POLLER_ERROR("Associating the AFD helper with the completion port failed: " +
                         std::to_string(GetLastError()));
        CloseHandle(helper);
        return nullptr;
    }
    // Nobody waits on the handle itself; spare the kernel signalling it.
    SetFileCompletionNotificationModes(helper, FILE_SKIP_SET_EVENT_ON_HANDLE);
    return helper;
}

/// The socket AFD knows: below any layered service provider stacked on `s`.
SOCKET base_socket(SOCKET s) {
    SOCKET base  = INVALID_SOCKET;
    DWORD  bytes = 0;
    if (WSAIoctl(s, SIO_BASE_HANDLE, nullptr, 0, &base, sizeof(base), &bytes, nullptr, nullptr) == 0 &&
        base != INVALID_SOCKET)
        return base;
    return s;
}

/// What to ask AFD for, given the events the caller watches. A reset, a failed
/// connect and the socket's own closing are always asked for: like epoll, errors
/// and hang-ups are reported whether or not they were requested.
ULONG to_afd_events(uint32_t events) {
    ULONG afd = kAfdPollAbort | kAfdPollConnectFail | kAfdPollLocalClose;
    if (events & PollIn)  afd |= kAfdPollReceive | kAfdPollAccept | kAfdPollDisconnect;
    if (events & PollOut) afd |= kAfdPollSend;
    return afd;
}

/// What AFD reported, as poller events.
///   - the peer's FIN is PollIn, as on epoll: the read that follows meets the end;
///   - a reset is PollIn as well as PollErr|PollHup, so the owner reads what came
///     before it (see Reactor::dispatch_events) and the read reports the reset.
uint32_t to_poll_events(ULONG afd) {
    uint32_t events = 0;
    if (afd & (kAfdPollReceive | kAfdPollAccept | kAfdPollDisconnect)) events |= PollIn;
    if (afd & kAfdPollSend)        events |= PollOut;
    if (afd & kAfdPollAbort)       events |= PollIn | PollErr | PollHup;
    if (afd & kAfdPollConnectFail) events |= PollErr;
    return events;
}

} // namespace

class IocpPoller final : public IOPoller {
public:
    IocpPoller() {
        iocp_ = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
        if (!iocp_) {
            LOG_POLLER_ERROR("CreateIoCompletionPort failed: " + std::to_string(GetLastError()));
            return;
        }
        LOG_POLLER_DEBUG("Created IOCP poller (AFD poll)");
    }

    ~IocpPoller() override {
        std::lock_guard<std::mutex> lock(mutex_);
        // Every request still in flight writes its status block and poll info when
        // it ends, so the states must outlive it: cancel all of them, then dequeue
        // the cancellations before anything is freed.
        for (const Group& group : groups_) CancelIoEx(group.afd, nullptr);
        drain_in_flight();
        for (const Group& group : groups_) CloseHandle(group.afd);
        groups_.clear();
        active_.clear();
        if (in_flight() > 0) {
            // Not seen to end within the drain's budget. Leaking the states is the
            // only safe thing left: freeing them would hand the kernel freed memory.
            LOG_POLLER_ERROR("IOCP poller destroyed with poll requests still in flight; "
                             "leaking their state");
            for (auto& state : all_states_) (void)state.release();
        }
        all_states_.clear();
        if (iocp_) {
            CloseHandle(iocp_);
            iocp_ = nullptr;
        }
    }

    bool add(socket_t fd, uint32_t events) override {
        std::lock_guard<std::mutex> lock(mutex_);

        // Already registered: answer as epoll does (EEXIST) and let the caller
        // reach for modify(). Overwriting active_[fd] would orphan the old state
        // with its request still in flight.
        if (active_.find(fd) != active_.end()) {
            LOG_POLLER_DEBUG("add: fd " + std::to_string(fd) + " is already registered; use modify()");
            return false;
        }
        if (!iocp_) return false;

        const size_t group = join_group();
        if (group == kNoGroup) return false;

        auto state_ptr = std::make_unique<SocketState>(fd, base_socket(fd), group);
        SocketState* state = state_ptr.get();
        state->desired = events;
        active_[fd] = state;
        all_states_.push_back(std::move(state_ptr));

        update(state);
        LOG_POLLER_DEBUG("add: fd " + std::to_string(fd) + " (events " + std::to_string(events) + ")");
        return true;
    }

    bool modify(socket_t fd, uint32_t events) override {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = active_.find(fd);
        if (it == active_.end()) return false;
        it->second->desired = events;
        update(it->second);
        return true;
    }

    bool remove(socket_t fd) override {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = active_.find(fd);
        if (it == active_.end()) return false;

        SocketState* state = it->second;
        state->removed = true;
        state->desired = 0;
        // Before the caller closes the socket. The cancelled request still
        // completes, and is discarded then — the state waits for it in all_states_.
        if (state->pending) cancel(state);
        active_.erase(it);
        // An error still owed for this socket must not be reported to the next
        // one Windows hands the same descriptor number to.
        failed_.erase(std::remove(failed_.begin(), failed_.end(), fd), failed_.end());
        ++removed_count_;
        return true;
    }

    int wait(PollResult* results, int max_results, int timeout_ms) override {
        if (max_results <= 0) return 0;
        int count = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            // Poll again what the last batch reported, now that the caller has
            // dealt with it (see the header comment).
            repoll_reported();
            count = report_failures(results, max_results);
        }

        const auto start = std::chrono::steady_clock::now();
        for (int pass = 0;; ++pass) {
            DWORD timeout = INFINITE;
            if (count > 0) {
                timeout = 0;
            } else if (timeout_ms >= 0) {
                const auto spent = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start).count();
                timeout = static_cast<DWORD>((std::max)(0LL, static_cast<long long>(timeout_ms) - spent));
            }

            static constexpr ULONG kMaxEntries = 128;
            OVERLAPPED_ENTRY entries[kMaxEntries];
            const ULONG room = static_cast<ULONG>((std::min)(static_cast<int>(kMaxEntries), max_results - count));
            ULONG dequeued = 0;
            if (room > 0 && iocp_ &&
                !GetQueuedCompletionStatusEx(iocp_, entries, room, &dequeued, timeout, FALSE)) {
                const DWORD err = GetLastError();
                if (err != WAIT_TIMEOUT && err != ERROR_ABANDONED_WAIT_0)
                    LOG_POLLER_ERROR("GetQueuedCompletionStatusEx failed: " + std::to_string(err));
                dequeued = 0;
            }

            bool repolled = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                for (ULONG i = 0; i < dequeued; ++i)
                    count = absorb(entries[i], results, count, repolled);
                count += report_failures(results + count, max_results - count);
                // Nothing for the caller, so nothing the caller still has to act
                // on: whatever was absorbed here was filtered out, and its socket
                // must be watched again before this loops back into the wait —
                // left for the next wait(), it would sit with no request at all
                // for the rest of this one, deaf to whatever arrived meanwhile.
                if (count == 0) repoll_reported();
                collect_garbage();
            }

            // A request cancelled because modify() asked for more than it watched
            // has just been re-issued, and its answer — often immediate — is what
            // the caller is waiting for. Look again rather than return empty-handed
            // (bounded: a handful of passes, each within what is left of the
            // caller's timeout — the last of them a mere look, once it is spent).
            if (count > 0 || !repolled || pass >= 3) break;
        }
        return count;
    }

    const char* name() const override { return "IOCP"; }

private:
    /// Sockets per AFD helper handle, as in wepoll and mio.
    static constexpr size_t kGroupSize = 32;
    static constexpr size_t kNoGroup   = static_cast<size_t>(-1);

    struct SocketState;

    /// One poll request. Standard layout with the status block first: the status
    /// block's address is what the request is issued with as its APC context, so
    /// it comes back as the completion's lpOverlapped and leads straight here.
    struct PollRequest {
        NtIoStatusBlock iosb;
        AfdPollInfo     info;
        SocketState*    owner;
    };

    struct SocketState {
        PollRequest request{};
        socket_t    fd;
        SOCKET      base;              ///< the handle AFD polls (below any LSP)
        size_t      group;             ///< index into groups_
        uint32_t    desired    = 0;    ///< the events the caller watches
        ULONG       polled     = 0;    ///< AFD events the request in flight asks for
        bool        pending    = false;  ///< a request is in flight
        bool        cancelling = false;  ///< ...and has been asked to stop
        bool        removed    = false;
        bool        closed     = false;  ///< closed under its request: nothing to poll

        SocketState(socket_t f, SOCKET b, size_t g) : fd(f), base(b), group(g) {
            request.owner = this;
        }
    };

    struct Group {
        HANDLE afd;
        size_t members;
    };

    HANDLE                                     iocp_ = nullptr;
    std::mutex                                 mutex_;
    std::unordered_map<socket_t, SocketState*> active_;      ///< registered sockets by fd
    std::vector<std::unique_ptr<SocketState>>  all_states_;  ///< owns every state, removed ones too
    std::vector<Group>                         groups_;
    /// Sockets whose completion went to the caller, polled again at the top of the
    /// next wait(). Fds rather than states, so one removed meanwhile is not found.
    std::vector<socket_t>                      pending_poll_;
    /// Sockets a request could not be issued for. Reported as PollErr — the owner
    /// learns at once that the socket cannot be watched, rather than finding out
    /// from a deadline — and polled no more until modify() says otherwise.
    std::vector<socket_t>                      failed_;
    size_t                                     removed_count_ = 0;

    /// A helper handle with room for one more socket, opening another when all are
    /// full. Called under mutex.
    size_t join_group() {
        for (size_t i = 0; i < groups_.size(); ++i) {
            if (groups_[i].members < kGroupSize) {
                ++groups_[i].members;
                return i;
            }
        }
        HANDLE afd = open_afd_helper(iocp_);
        if (!afd) return kNoGroup;
        groups_.push_back(Group{afd, 1});
        return groups_.size() - 1;
    }

    /// Issue a fresh request for every socket in pending_poll_. Called under mutex.
    void repoll_reported() {
        for (const socket_t fd : pending_poll_) {
            const auto it = active_.find(fd);
            if (it != active_.end()) update(it->second);
        }
        pending_poll_.clear();
    }

    /// Bring the socket's request in line with what it watches. Called under mutex.
    void update(SocketState* state) {
        if (state->removed || state->closed) return;
        const ULONG want = to_afd_events(state->desired);
        if (state->pending) {
            // The request in flight already covers it: leave it. It may complete
            // for an event no longer watched — that is filtered out, and the
            // socket polled again with the narrower set.
            if ((want & ~state->polled) == 0) return;
            // It asks for less than is now watched (write interest raised): it has
            // to go, and is issued again when its cancellation is dequeued.
            if (!state->cancelling) cancel(state);
            return;
        }
        if (state->desired == 0) return;
        issue(state, want);
    }

    /// Issue a poll request for `want`. Called under mutex.
    void issue(SocketState* state, ULONG want) {
        PollRequest& r = state->request;
        r.info.Timeout.QuadPart          = (std::numeric_limits<LONGLONG>::max)();
        r.info.NumberOfHandles           = 1;
        r.info.Exclusive                 = FALSE;
        r.info.Handles[0].Handle         = reinterpret_cast<HANDLE>(state->base);
        r.info.Handles[0].Events         = want;
        r.info.Handles[0].Status         = 0;
        r.iosb.Status                    = kStatusPending;
        r.iosb.Information               = 0;

        // Success and pending alike leave a completion to come: the helper does not
        // skip the port on synchronous success.
        const NtStatus status = nt_api().device_io_control(
            groups_[state->group].afd, nullptr, nullptr, &r.iosb, &r.iosb, kIoctlAfdPoll,
            &r.info, sizeof(r.info), &r.info, sizeof(r.info));
        if (status == kStatusSuccess || status == kStatusPending) {
            state->pending    = true;
            state->cancelling = false;
            state->polled     = want;
            return;
        }
        LOG_POLLER_WARN("AFD poll on fd " + std::to_string(state->fd) + " failed (NTSTATUS " +
                        std::to_string(static_cast<long>(status)) + "); reporting an error");
        failed_.push_back(state->fd);
    }

    /// Ask the request in flight to stop. Its completion still arrives (cancelled,
    /// or with the events it had already seen). Called under mutex.
    void cancel(SocketState* state) {
        state->cancelling = true;
        // CancelIoEx identifies a request by the status block it was issued with.
        CancelIoEx(groups_[state->group].afd,
                   reinterpret_cast<LPOVERLAPPED>(&state->request.iosb));
    }

    /// Fold one dequeued completion into `results`. Called under mutex.
    int absorb(const OVERLAPPED_ENTRY& entry, PollResult* results, int count, bool& repolled) {
        if (!entry.lpOverlapped) return count;
        const auto* request = reinterpret_cast<const PollRequest*>(entry.lpOverlapped);
        SocketState* state = request->owner;

        state->pending    = false;
        state->cancelling = false;
        state->polled     = 0;
        if (state->removed) return count;   // freed by collect_garbage()

        const NtStatus status = request->iosb.Status;
        if (status == kStatusCancelled) {
            // Cancelled by update() to watch more than it did: issue the wider one.
            update(state);
            repolled = true;
            return count;
        }

        uint32_t events = 0;
        if (status < 0) {
            events = PollErr;   // the request itself failed
        } else if (request->info.NumberOfHandles >= 1) {
            const ULONG afd = request->info.Handles[0].Events;
            if (afd & kAfdPollLocalClose) {
                // Closed without remove() first. Nothing left to poll; the owner
                // removes it in its own time.
                state->closed = true;
                return count;
            }
            events = to_poll_events(afd);
        }
        events &= state->desired | PollErr | PollHup;
        pending_poll_.push_back(state->fd);
        if (events == 0) return count;
        return merge(results, count, state->fd, events);
    }

    /// Report each socket a request could not be issued for, once. Called under mutex.
    int report_failures(PollResult* results, int max_results) {
        int count = 0;
        while (!failed_.empty() && count < max_results) {
            const socket_t fd = failed_.back();
            failed_.pop_back();
            const auto it = active_.find(fd);
            if (it == active_.end() || it->second->pending) continue;
            count = merge(results, count, fd, PollErr);
        }
        return count;
    }

    static int merge(PollResult* results, int count, socket_t fd, uint32_t events) {
        for (int i = 0; i < count; ++i) {
            if (results[i].fd == fd) {
                results[i].events |= events;
                return count;
            }
        }
        results[count].fd     = fd;
        results[count].events = events;
        return count + 1;
    }

    /// Free removed states whose request has ended. Called under mutex; runs only
    /// once enough have piled up to be worth the sweep.
    void collect_garbage() {
        if (removed_count_ == 0) return;
        if (removed_count_ < 64 && removed_count_ * 2 < all_states_.size()) return;
        auto done = [](const std::unique_ptr<SocketState>& s) { return s->removed && !s->pending; };
        for (const auto& s : all_states_)
            if (done(s)) --groups_[s->group].members;
        const size_t before = all_states_.size();
        all_states_.erase(std::remove_if(all_states_.begin(), all_states_.end(), done), all_states_.end());
        removed_count_ -= before - all_states_.size();
    }

    size_t in_flight() const {
        size_t n = 0;
        for (const auto& s : all_states_)
            if (s->pending) ++n;
        return n;
    }

    /// Dequeue completions until no request is in flight, or about a second has
    /// gone. Called under mutex, from the destructor only.
    void drain_in_flight() {
        if (!iocp_) return;
        for (int tries = 0; tries < 50 && in_flight() > 0; ++tries) {
            OVERLAPPED_ENTRY entries[64];
            ULONG dequeued = 0;
            if (!GetQueuedCompletionStatusEx(iocp_, entries, 64, &dequeued, 20, FALSE)) continue;
            for (ULONG i = 0; i < dequeued; ++i) {
                if (!entries[i].lpOverlapped) continue;
                reinterpret_cast<const PollRequest*>(entries[i].lpOverlapped)->owner->pending = false;
            }
        }
    }
};

#endif // POLLER_USE_IOCP

//=============================================================================
// POSIX fallback: poll() implementation
//=============================================================================

#if defined(POLLER_USE_POLL)

#include <mutex>
#include <unordered_map>
#include <vector>

class PollPoller final : public IOPoller {
public:
    PollPoller() {
        LOG_POLLER_DEBUG("Created poll() poller");
    }
    
    ~PollPoller() override = default;
    
    bool add(socket_t fd, uint32_t events) override {
        std::lock_guard<std::mutex> lock(mutex_);
        // Reject a duplicate like every other backend does — see IocpPoller::add().
        if (!registered_.emplace(fd, events).second) return false;
        dirty_ = true;
        return true;
    }
    
    bool modify(socket_t fd, uint32_t events) override {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = registered_.find(fd);
        if (it == registered_.end()) return false;
        it->second = events;
        dirty_ = true;
        return true;
    }
    
    bool remove(socket_t fd) override {
        std::lock_guard<std::mutex> lock(mutex_);
        auto erased = registered_.erase(fd);
        dirty_ = true;
        return erased > 0;
    }
    
    int wait(PollResult* results, int max_results, int timeout_ms) override {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (dirty_) {
                rebuild_pollfd_array();
                dirty_ = false;
            }
        }
        
        if (pollfds_.empty()) {
            if (timeout_ms > 0) {
                struct timespec ts;
                ts.tv_sec = timeout_ms / 1000;
                ts.tv_nsec = (timeout_ms % 1000) * 1000000L;
                nanosleep(&ts, nullptr);
            }
            return 0;
        }
        
        int n = poll(pollfds_.data(), static_cast<nfds_t>(pollfds_.size()), timeout_ms);
        
        if (n < 0) {
            if (errno != EINTR) {
                LOG_POLLER_ERROR("poll() failed: " + std::string(strerror(errno)));
            }
            return -1;
        }
        
        if (n == 0) return 0;
        
        int count = 0;
        for (size_t i = 0; i < pollfds_.size() && count < max_results; ++i) {
            if (pollfds_[i].revents == 0) continue;
            
            results[count].fd = pollfds_[i].fd;
            results[count].events = 0;
            if (pollfds_[i].revents & POLLIN)  results[count].events |= PollIn;
            if (pollfds_[i].revents & POLLOUT) results[count].events |= PollOut;
            if (pollfds_[i].revents & POLLERR) results[count].events |= PollErr;
            if (pollfds_[i].revents & POLLHUP) results[count].events |= PollHup;
            ++count;
        }
        
        return count;
    }
    
    const char* name() const override { return "poll"; }
    
private:
    std::mutex mutex_;
    std::unordered_map<socket_t, uint32_t> registered_;
    std::vector<struct pollfd> pollfds_;
    bool dirty_ = false;
    
    void rebuild_pollfd_array() {
        pollfds_.clear();
        pollfds_.reserve(registered_.size());
        
        for (auto& [fd, events] : registered_) {
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = 0;
            if (events & PollIn)  pfd.events |= POLLIN;
            if (events & PollOut) pfd.events |= POLLOUT;
            pfd.revents = 0;
            pollfds_.push_back(pfd);
        }
    }
};

#endif // POLLER_USE_POLL

//=============================================================================
// Factory
//=============================================================================

std::unique_ptr<IOPoller> IOPoller::create() {
#if defined(POLLER_USE_EPOLL)
    return std::make_unique<EpollPoller>();
#elif defined(POLLER_USE_KQUEUE)
    return std::make_unique<KqueuePoller>();
#elif defined(POLLER_USE_IOCP)
    return std::make_unique<IocpPoller>();
#elif defined(POLLER_USE_POLL)
    return std::make_unique<PollPoller>();
#else
    #error "No I/O multiplexer available for this platform"
#endif
}

} // namespace librats
