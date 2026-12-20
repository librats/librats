#include "librats/bittorrent/tracker.h"

#include "librats/core/log.h"
#include "librats/wire/address_codec.h"

#include <degitx/async/sync.hpp>
#include <degitx/async/timeout.hpp>
#include <degitx/bencode/bencode.hpp>
#include <degitx/core/byte_io.hpp>
#include <degitx/core/endian.hpp>
#include <degitx/net/resolve.hpp>
#include <degitx/net/udp.hpp>
#include <degitx/sys/random.hpp>
#include <degitx/url/percent.hpp>
#include <degitx/url/url.hpp>

#include <algorithm>
#include <array>
#include <format>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

namespace librats::bittorrent {

namespace async = degitx::async;
namespace http = degitx::http;
namespace net = degitx::net;

namespace {

// BEP 15.
constexpr std::uint64_t kProtocolId = 0x41727101980;
constexpr std::uint32_t kConnect = 0;
constexpr std::uint32_t kAnnounce = 1;
constexpr std::uint32_t kError = 3;

// A datagram that has gone unanswered this long was lost, or its answer was.
constexpr std::chrono::seconds kAskAgain{3};

// The name of a tracker is given up on after this, its wait for a thread included. The system asks
// every DNS server it knows, twice for five seconds each as a rule: this covers three.
constexpr std::chrono::seconds kLookupTimeout{30};

// An answer is a few kilobytes; more comes from something that is no tracker.
constexpr std::size_t kMaxAnswer = std::size_t{1024} * 1024;

// Peers given by name that are looked up, and how long one lookup may take.
constexpr std::size_t kMaxNamedPeers = 16;
constexpr std::chrono::seconds kNameTimeout{2};

// Whoever guesses a transaction id can answer for the tracker, so they come from the OS.
std::uint32_t random_id() {
    return static_cast<std::uint32_t>(degitx::sys::secure_random_u64());
}

std::string_view http_event(TrackerEvent event) {
    switch (event) {
    case TrackerEvent::Started:
        return "started";
    case TrackerEvent::Stopped:
        return "stopped";
    case TrackerEvent::Completed:
        return "completed";
    case TrackerEvent::None:
        break;
    }
    return "";
}

std::uint32_t udp_event(TrackerEvent event) {
    switch (event) {
    case TrackerEvent::Completed:
        return 1;
    case TrackerEvent::Started:
        return 2;
    case TrackerEvent::Stopped:
        return 3;
    case TrackerEvent::None:
        break;
    }
    return 0;
}

// What comes back for a request with `transaction`, after its action and its transaction id.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-reference-coroutine-parameters): ask_udp()'s socket
async::Task<Result<Bytes>> receive_answer(net::UdpSocket& socket, Address tracker,
                                          std::uint32_t action, std::uint32_t transaction) {
    std::array<std::byte, 2048> buffer{};
    while (true) {
        DEGITX_CO_TRY_ASSIGN(const net::Datagram datagram, co_await socket.receive_from(buffer));
        const ByteView answer = to_uint8(std::span<const std::byte>(buffer).first(datagram.size));
        degitx::ByteReader in(answer.as_bytes());
        const auto got = in.read_be<std::uint32_t>();
        const auto id = in.read_be<std::uint32_t>();
        // Anybody can send to the socket: what is not the answer is not looked at.
        if (datagram.from != tracker || !got || id != transaction) {
            continue;
        }
        const Bytes rest(answer.begin() + 8, answer.end());
        if (*got == kError) {
            co_return Error{Errc::permission_denied, std::string(rest.begin(), rest.end())};
        }
        if (*got == action) {
            co_return rest;
        }
    }
}

// Sends `request` until it is answered: give it a time with with_timeout().
// NOLINTNEXTLINE(cppcoreguidelines-avoid-reference-coroutine-parameters): as above
async::Task<Result<Bytes>> ask_tracker(net::UdpSocket& socket, Address tracker, Bytes request,
                                       std::uint32_t action, std::uint32_t transaction) {
    while (true) {
        DEGITX_CO_TRY(co_await socket.send_to(ByteView(request).as_bytes(), tracker));
        auto answer = co_await async::with_timeout(
            receive_answer(socket, tracker, action, transaction), kAskAgain);
        if (answer != Errc::timed_out) {
            co_return answer;
        }
    }
}

// The dictionary form of "peers": an "ip" that is no address is a host name (BEP 3).
void read_peer_list(degitx::bencode::Node list, TrackerResponse& out) {
    for (const degitx::bencode::Node peer : list.elements()) {
        const auto host = peer.find("ip").get_string();
        const auto port = peer.find("port").get_integer();
        if (!host || !port || !std::in_range<std::uint16_t>(*port) || *port == 0) {
            continue;
        }
        const auto number = static_cast<std::uint16_t>(*port);
        if (const auto ip = IpAddress::parse(*host)) {
            out.peers.push_back({.ip = *ip, .port = number});
        } else if (out.named_peers.size() < kMaxNamedPeers) {
            out.named_peers.push_back({.host = std::string(*host), .port = number});
        }
    }
}

} // namespace

std::chrono::seconds TrackerResponse::next_announce() const noexcept {
    const std::uint32_t asked = (std::max)(interval, min_interval);
    return std::chrono::seconds(std::clamp<std::uint32_t>(asked == 0 ? 1800 : asked, 60, 3600));
}

struct Trackers::Name {
    async::Event known;
    Result<std::vector<IpAddress>> addresses = Errc::cancelled;
};

Trackers::Trackers(async::EventLoop& loop, async::ThreadPool& lookups,
                   std::chrono::milliseconds timeout)
    : loop_(&loop),
      lookups_(&lookups),
      timeout_(timeout),
      http_(lookups, {.limits = {.max_body_size = kMaxAnswer},
                      .connect_timeout = timeout,
                      .io_timeout = timeout,
                      .user_agent = "librats"}),
      tasks_(loop) {}

void Trackers::announce(const std::vector<std::string>& urls, const TrackerRequest& request,
                        const Answered& answered) {
    for (const std::string& url : urls) {
        ++running_;
        tasks_.spawn(announce_one(url, request, answered));
    }
}

void Trackers::finish(std::chrono::milliseconds grace, std::function<void()> idle) {
    if (running_ == 0) {
        idle();
        return;
    }
    idle_ = std::move(idle);
    give_up_ = loop_->add_timer(grace, [this] { tasks_.request_stop(); });
}

void Trackers::tell_idle() {
    if (const auto idle = std::exchange(idle_, nullptr)) {
        idle(); // last: it may destroy this
    }
}

async::Task<void> Trackers::announce_one(std::string url, TrackerRequest request,
                                         Answered answered) {
    const auto answer = co_await ask(url, request);
    if (answer) {
        DEGITX_LOG_DEBUG(kLogBtTracker, "← {}: {} peers, interval {}s", url, answer->peers.size(),
                         answer->interval);
        if (answered) {
            answered(*answer);
        }
    } else {
        DEGITX_LOG_DEBUG(kLogBtTracker, "✗ {}: {}", url, answer.error().message());
    }
    if (--running_ == 0) {
        http_.close_idle(); // the next announce is half an hour away
        // From the loop, when this task is no longer in the scope that goes with it.
        loop_->post([this] { tell_idle(); });
    }
}

async::Task<Result<TrackerResponse>> Trackers::ask(std::string url, TrackerRequest request) {
    auto answer = Result<TrackerResponse>(Error{Errc::unsupported, "no such kind of tracker"});
    if (url.starts_with("udp://")) {
        answer = co_await ask_udp(std::move(url), request);
    } else if (url.starts_with("http://") || url.starts_with("https://")) {
        answer = co_await ask_http(std::move(url), request);
    }
    if (!answer) {
        co_return answer;
    }
    for (const HostAddress& peer : answer->named_peers) {
        const auto ips =
            co_await async::with_timeout(net::resolve(*lookups_, peer.host), kNameTimeout);
        if (ips) {
            answer->peers.push_back({.ip = ips->front(), .port = peer.port});
        }
    }
    co_return answer;
}

async::Task<Result<TrackerResponse>> Trackers::ask_http(std::string url, TrackerRequest request) {
    const std::string announce = tracker_detail::build_http_announce_url(url, request);
    // The client looks the name up itself. This one is so that its time is not spent on a name
    // that is not answered for, nor on waiting behind such names.
    DEGITX_CO_TRY_ASSIGN(const degitx::url::Url parsed, degitx::url::Url::parse(announce));
    DEGITX_CO_TRY(co_await look_up(std::string(parsed.hostname())));
    DEGITX_CO_TRY_ASSIGN(const http::ClientResponse page,
                         co_await async::with_timeout(http_.get(announce), timeout_));
    if (page.response.status != 200) {
        co_return Error{Errc::protocol_error, std::format("HTTP status {}", page.response.status)};
    }
    co_return tracker_detail::parse_http_response(ByteView(page.body));
}

async::Task<Result<TrackerResponse>> Trackers::ask_udp(std::string url, TrackerRequest request) {
    // udp://host:port[/...]
    std::string_view authority = std::string_view(url).substr(6);
    authority = authority.substr(0, authority.find('/'));
    const auto target = HostAddress::parse(authority);
    if (!target) {
        co_return Error{Errc::invalid_argument, "the URL has no host and port"};
    }
    DEGITX_CO_TRY_ASSIGN(const std::vector<IpAddress> ips, co_await look_up(target->host));
    const auto v4 = std::ranges::find_if(ips, &IpAddress::is_v4);
    if (v4 == ips.end()) {
        co_return Error{Errc::not_found, std::format("{} has no IPv4 address", target->host)};
    }
    co_return co_await async::with_timeout(
        ask_udp_at({.ip = *v4, .port = target->port}, std::move(request)), timeout_);
}

async::Task<Result<TrackerResponse>> Trackers::ask_udp_at(Address tracker,
                                                          TrackerRequest request) {
    DEGITX_CO_TRY_ASSIGN(
        net::UdpSocket socket,
        net::UdpSocket::bind(*loop_, {.ip = IpAddress::any(IpFamily::v4), .port = 0}));

    std::uint32_t transaction = random_id();
    Bytes hello;
    degitx::append_be<std::uint64_t>(hello, kProtocolId);
    degitx::append_be<std::uint32_t>(hello, kConnect);
    degitx::append_be<std::uint32_t>(hello, transaction);
    DEGITX_CO_TRY_ASSIGN(const Bytes connected,
                         co_await ask_tracker(socket, tracker, hello, kConnect, transaction));
    degitx::ByteReader in(ByteView(connected).as_bytes());
    const auto connection = in.read_be<std::uint64_t>();
    if (!connection) {
        co_return Error{Errc::protocol_error, "a connect answer without a connection id"};
    }

    transaction = random_id();
    Bytes announce;
    degitx::append_be<std::uint64_t>(announce, *connection);
    degitx::append_be<std::uint32_t>(announce, kAnnounce);
    degitx::append_be<std::uint32_t>(announce, transaction);
    announce.insert(announce.end(), request.info_hash.begin(), request.info_hash.end());
    announce.insert(announce.end(), request.peer_id.begin(), request.peer_id.end());
    degitx::append_be<std::uint64_t>(announce, request.downloaded);
    degitx::append_be<std::uint64_t>(announce, request.left);
    degitx::append_be<std::uint64_t>(announce, request.uploaded);
    degitx::append_be<std::uint32_t>(announce, udp_event(request.event));
    degitx::append_be<std::uint32_t>(announce, 0);           // our address: the one this came from
    degitx::append_be<std::uint32_t>(announce, random_id()); // a key, the same if it moves
    degitx::append_be<std::uint32_t>(announce, request.numwant);
    degitx::append_be<std::uint16_t>(announce, request.port);
    DEGITX_CO_TRY_ASSIGN(const Bytes answer,
                         co_await ask_tracker(socket, tracker, announce, kAnnounce, transaction));
    degitx::ByteReader body(ByteView(answer).as_bytes());
    const auto interval = body.read_be<std::uint32_t>();
    const auto leechers = body.read_be<std::uint32_t>();
    const auto seeders = body.read_be<std::uint32_t>();
    if (!interval || !leechers || !seeders) {
        co_return Error{Errc::protocol_error, "a short announce answer"};
    }
    TrackerResponse out;
    out.interval = *interval;
    out.complete = *seeders;
    out.incomplete = *leechers;
    out.peers = read_compact_v4_addresses(
        std::string_view(reinterpret_cast<const char*>(answer.data()), answer.size()).substr(12));
    co_return out;
}

async::Task<Result<std::vector<IpAddress>>> Trackers::look_up(std::string host) {
    if (const auto found = names_.find(host); found != names_.end()) {
        const std::shared_ptr<Name> name = found->second;
        DEGITX_CO_TRY(co_await name->known.wait());
        co_return name->addresses;
    }
    const auto name = std::make_shared<Name>();
    names_.emplace(host, name);
    name->addresses = co_await async::with_timeout(net::resolve(*lookups_, host), kLookupTimeout);
    names_.erase(host);
    name->known.set();
    co_return name->addresses;
}

namespace tracker_detail {

std::string build_http_announce_url(const std::string& base, const TrackerRequest& request) {
    const auto escape = [](const auto& id) {
        return degitx::url::percent_encode(
            std::string_view(reinterpret_cast<const char*>(id.data()), id.size()),
            degitx::url::EncodeSet::unreserved);
    };
    std::string url =
        std::format("{}{}info_hash={}&peer_id={}&port={}&uploaded={}&downloaded={}&left={}&numwant="
                    "{}&compact=1",
                    base, base.find('?') == std::string::npos ? '?' : '&',
                    escape(request.info_hash), escape(request.peer_id), request.port,
                    request.uploaded, request.downloaded, request.left, request.numwant);
    if (request.event != TrackerEvent::None) {
        url += std::format("&event={}", http_event(request.event));
    }
    return url;
}

Result<TrackerResponse> parse_http_response(ByteView body) {
    DEGITX_TRY_ASSIGN(const auto document, degitx::bencode::decode(body.as_bytes()));
    const degitx::bencode::Node answer = document.root();
    if (!answer.is_dict()) {
        return Error{Errc::parse_error, "the answer is not a dictionary"};
    }
    if (const auto failure = answer.find("failure reason"); failure) {
        return Error{Errc::permission_denied,
                     std::string(failure.get_string().value_or("(not a string)"))};
    }
    TrackerResponse out;
    // A count or an interval out of its 32 bits is not taken.
    const auto read = [&](std::string_view key, std::uint32_t& field) {
        const auto value = answer.find(key).get_integer();
        if (value && std::in_range<std::uint32_t>(*value)) {
            field = static_cast<std::uint32_t>(*value);
        }
    };
    read("interval", out.interval);
    read("min interval", out.min_interval);
    read("complete", out.complete);
    read("incomplete", out.incomplete);
    const degitx::bencode::Node peers = answer.find("peers");
    if (const auto compact = peers.get_string()) {
        out.peers = read_compact_v4_addresses(*compact);
    } else if (peers.is_list()) {
        read_peer_list(peers, out);
    }
    return out;
}

} // namespace tracker_detail

} // namespace librats::bittorrent
