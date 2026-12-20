#pragma once

// Trackers: announces to the servers that know who else is in a torrent (BEP 3 over HTTP and
// HTTPS, BEP 15 over UDP).
//
// An announce says how far we are and brings back a list of peers. It is a task of the BitTorrent
// loop: a name that is slow to resolve or a tracker that never answers holds up nothing. The
// announces belong to the session and not to the torrent, so that "stopped" still goes out when
// the torrent is gone.
//
// https:// trackers need libdegitx with TLS (DEGITX_WITH_OPENSSL); without it an announce to one
// fails, and nothing is sent in the clear.

#include "librats/bittorrent/types.h"
#include "librats/core/address.h"
#include "librats/core/bytes.h"
#include "librats/core/result.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/task.hpp>
#include <degitx/async/task_scope.hpp>
#include <degitx/async/thread_pool.hpp>
#include <degitx/http/client.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace librats::bittorrent {

enum class TrackerEvent : std::uint8_t {
    None,
    Started,
    Stopped,
    Completed
};

struct TrackerRequest {
    InfoHash info_hash{};
    PeerId peer_id{};
    std::uint16_t port = 0;
    std::uint64_t uploaded = 0;
    std::uint64_t downloaded = 0;
    std::uint64_t left = 0;
    TrackerEvent event = TrackerEvent::None;
    std::uint32_t numwant = 50;
};

struct TrackerResponse {
    std::uint32_t interval = 1800; // seconds until the next announce
    std::uint32_t min_interval = 0;
    std::uint32_t complete = 0;   // seeders
    std::uint32_t incomplete = 0; // leechers
    std::vector<Address> peers;
    std::vector<HostAddress> named_peers; // given by name, as few trackers do

    // When to announce again: what the tracker asks for, within a minute and an hour.
    [[nodiscard]] std::chrono::seconds next_announce() const noexcept;
};

// On one thread: the loop's, or the owner's while the loop does not run.
class Trackers {
public:
    using Answered = std::function<void(const TrackerResponse&)>;

    // `lookups` resolves the trackers' names. `timeout` bounds one announce, counted from when the
    // name of its tracker is known: how long that takes is up to the names before it.
    Trackers(degitx::async::EventLoop& loop, degitx::async::ThreadPool& lookups,
             std::chrono::milliseconds timeout = std::chrono::seconds(10));
    Trackers(const Trackers&) = delete;
    Trackers& operator=(const Trackers&) = delete;
    Trackers(Trackers&&) = delete;
    Trackers& operator=(Trackers&&) = delete;
    ~Trackers() = default; // idle by then, or not a task ran

    // Announces to each of `urls`. `answered`, if any, is called for every one that answers.
    void announce(const std::vector<std::string>& urls, const TrackerRequest& request,
                  const Answered& answered);

    // One announce; the error says why there is no answer, in the tracker's words if it refused.
    [[nodiscard]] degitx::async::Task<Result<TrackerResponse>> ask(std::string url,
                                                                   TrackerRequest request);

    // Gives the announces under way `grace` to end and then cancels them. `idle` is called once
    // none is left, which may be at once. There is no announcing after this.
    void finish(std::chrono::milliseconds grace, std::function<void()> idle);

private:
    struct Name; // one that is being looked up

    degitx::async::Task<void> announce_one(std::string url, TrackerRequest request,
                                           Answered answered);
    degitx::async::Task<Result<TrackerResponse>> ask_http(std::string url, TrackerRequest request);
    degitx::async::Task<Result<TrackerResponse>> ask_udp(std::string url, TrackerRequest request);
    degitx::async::Task<Result<TrackerResponse>> ask_udp_at(Address tracker,
                                                            TrackerRequest request);
    // The addresses of a tracker, of which there is at least one. Torrents mostly have the same
    // trackers, so whoever asks for a name that is being looked up waits for that lookup: a name
    // nobody answers for costs one thread, and not one for every torrent that has it.
    degitx::async::Task<Result<std::vector<IpAddress>>> look_up(std::string host);
    void tell_idle();

    degitx::async::EventLoop* loop_;
    degitx::async::ThreadPool* lookups_;
    std::chrono::milliseconds timeout_;
    std::unordered_map<std::string, std::shared_ptr<Name>> names_;
    degitx::http::Client http_;
    std::size_t running_ = 0;
    std::function<void()> idle_;
    degitx::async::Timer give_up_;
    degitx::async::TaskScope tasks_; // last: the tasks use the rest
};

// For tests of the wire format without a tracker.
namespace tracker_detail {
[[nodiscard]] std::string build_http_announce_url(const std::string& base,
                                                  const TrackerRequest& request);
// A refusal ("failure reason") is an error with that text.
[[nodiscard]] Result<TrackerResponse> parse_http_response(ByteView body);
} // namespace tracker_detail

} // namespace librats::bittorrent
