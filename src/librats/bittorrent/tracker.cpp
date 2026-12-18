#include "librats/bittorrent/tracker.h"

#include "librats/bittorrent/byte_io.h"
#include "librats/core/log.h"
#include "librats/core/socket.h"
#include "librats/util/http.h"
#include "librats/util/network_utils.h"

#include <degitx/bencode/bencode.hpp>
#include <degitx/sys/random.hpp>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <limits>
#include <span>
#include <sstream>
#include <string_view>
#include <thread>

namespace librats::bittorrent {

namespace {

// UDP BEP 15 constants.
constexpr std::int64_t  kUdpMagic       = 0x41727101980LL;
constexpr std::uint32_t kActionConnect  = 0;
constexpr std::uint32_t kActionAnnounce = 1;
constexpr std::uint32_t kActionError    = 3;

// Transaction ids and the announce key: whoever guesses them can answer for the
// tracker, so they come from the OS.
std::uint32_t random_u32() {
    return static_cast<std::uint32_t>(degitx::sys::secure_random_u64());
}

// Parse a TCP/UDP port out of an untrusted tracker URL. Returns 0 on anything
// that is not a plain 1..65535 decimal number. std::stoi must NOT be used here:
// a hostile ".torrent"/magnet `tr=udp://host:notaport` would throw
// std::invalid_argument out of the detached announce worker → std::terminate.
std::uint16_t parse_port(const std::string& s) {
    if (s.empty()) return 0;
    std::uint32_t v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') return 0;
        v = v * 10 + std::uint32_t(c - '0');
        if (v > 65535) return 0;
    }
    return std::uint16_t(v);
}

const char* http_event(TrackerEvent e) {
    switch (e) {
        case TrackerEvent::Started:   return "started";
        case TrackerEvent::Stopped:   return "stopped";
        case TrackerEvent::Completed: return "completed";
        default:                      return "";
    }
}

// UDP event codes differ from our enum order, so map explicitly.
std::uint32_t udp_event(TrackerEvent e) {
    switch (e) {
        case TrackerEvent::Completed: return 1;
        case TrackerEvent::Started:   return 2;
        case TrackerEvent::Stopped:   return 3;
        default:                      return 0;
    }
}

std::string url_encode_binary(const std::uint8_t* data, std::size_t len) {
    std::ostringstream o;
    o.fill('0');
    o << std::hex;
    for (std::size_t i = 0; i < len; ++i) {
        const std::uint8_t c = data[i];
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') o << char(c);
        else o << '%' << std::setw(2) << int(c);
    }
    return o.str();
}

std::vector<Address> parse_compact_peers(std::string_view data) {
    std::vector<Address> peers;
    for (std::size_t i = 0; i + 6 <= data.size(); i += 6) {
        const auto* b = reinterpret_cast<const std::uint8_t*>(data.data() + i);
        std::ostringstream ip;
        ip << int(b[0]) << '.' << int(b[1]) << '.' << int(b[2]) << '.' << int(b[3]);
        peers.emplace_back(ip.str(), read_u16_be(b + 4));
    }
    return peers;
}

std::vector<Address> parse_dict_peers(degitx::bencode::Node list) {
    std::vector<Address> peers;
    for (const degitx::bencode::Node d : list.elements()) {
        const auto host = d.find("ip").get_string();
        const auto port = d.find("port").get_integer();
        if (!host || !port || *port <= 0 || *port > 65535) continue;
        // BEP 3 dictionary model: "ip" may be a dotted-quad, an IPv6 literal, OR a
        // DNS name. Address is strictly numeric, so a name must be resolved here
        // (we already run on a blocking announce worker) — feeding it to the numeric
        // Address ctor would assert in debug and silently drop the peer in release.
        auto ip = IpAddress::parse(*host);
        if (!ip) {
            const std::string name(*host);
            std::string resolved = network_utils::resolve_hostname(name);
            if (resolved.empty()) resolved = network_utils::resolve_hostname_v6(name);
            ip = IpAddress::parse(resolved);
        }
        if (ip) peers.emplace_back(*ip, std::uint16_t(*port));
    }
    return peers;
}

// Wait for a UDP datagram for up to @p total_timeout_ms, but in short slices so a
// pending cancellation (e.g. shutdown) aborts the wait within one slice instead
// of blocking for the whole timeout against an unresponsive tracker. Returns the
// datagram, or empty on timeout / cancellation.
Bytes receive_udp_sliced(socket_t sock, std::size_t maxlen, Address& sender, int total_timeout_ms,
                         const TrackerCancelPredicate& cancelled) {
    if (!cancelled) {
        // No cancellation wanted — one plain blocking wait (fast path).
        return receive_udp_data(sock, maxlen, sender, total_timeout_ms);
    }
    constexpr int kSliceMs = 200;
    int elapsed = 0;
    while (elapsed < total_timeout_ms) {
        if (cancelled()) return {};
        const int slice = (std::min)(kSliceMs, total_timeout_ms - elapsed);
        Bytes data = receive_udp_data(sock, maxlen, sender, slice);
        if (!data.empty()) return data;
        elapsed += slice;
    }
    return {};
}

TrackerResponse announce_http(const std::string& url, const TrackerRequest& req, int timeout_ms,
                              const TrackerCancelPredicate& cancelled) {
    TrackerResponse out;
    if (cancelled && cancelled()) { out.failure_reason = "cancelled"; return out; }

    http::Options opt;
    opt.connect_timeout_ms = timeout_ms;
    opt.read_timeout_ms    = timeout_ms;
    opt.total_timeout_ms   = timeout_ms;
    // A tracker reply is a short bencoded dict; a "tracker" that streams megabytes
    // is broken or hostile, and either way must not grow this worker without bound.
    opt.max_body_bytes     = 1024 * 1024;
    // Polled during the wait, so shutdown does not have to sit out the timeout —
    // the UDP path has always honoured this and the HTTP one used to ignore it.
    opt.cancelled          = cancelled;

    http::Response resp;
    if (!http::get(tracker_detail::build_http_announce_url(url, req), opt, resp)) {
        out.failure_reason = "no response";
        return out;
    }
    if (resp.status != 200) {
        out.failure_reason = "http status " + std::to_string(resp.status);
        return out;
    }
    if (resp.body.empty()) { out.failure_reason = "empty response"; return out; }
    return tracker_detail::parse_http_response(Bytes(resp.body.begin(), resp.body.end()));
}

TrackerResponse announce_udp(const std::string& url, const TrackerRequest& req, int timeout_ms,
                             const TrackerCancelPredicate& cancelled) {
    TrackerResponse out;
    if (cancelled && cancelled()) { out.failure_reason = "cancelled"; return out; }

    // Parse udp://host:port[/...]
    std::string rest = url.substr(6);
    if (const std::size_t slash = rest.find('/'); slash != std::string::npos) rest = rest.substr(0, slash);
    const std::size_t colon = rest.find(':');
    if (colon == std::string::npos) { out.failure_reason = "bad udp url"; return out; }
    const std::string host = rest.substr(0, colon);
    const std::uint16_t port = parse_port(rest.substr(colon + 1));
    if (port == 0) { out.failure_reason = "bad udp port"; return out; }

    socket_t sock = create_udp_socket(0, "", AddressFamily::IPv4);
    if (!is_valid_socket(sock)) { out.failure_reason = "socket"; return out; }
    struct Closer { socket_t s; ~Closer() { if (is_valid_socket(s)) close_socket(s); } } closer{sock};

    // 1) connect
    const std::uint32_t tid1 = random_u32();
    Bytes creq(16);
    write_u64_be(creq.data(), std::uint64_t(kUdpMagic));
    write_u32_be(creq.data() + 8, kActionConnect);
    write_u32_be(creq.data() + 12, tid1);
    if (send_udp_data(sock, creq, host, port, AddressFamily::IPv4) <= 0) { out.failure_reason = "send"; return out; }

    Address sender;
    Bytes cresp = receive_udp_sliced(sock, 2048, sender, timeout_ms, cancelled);
    if (cresp.size() < 16 || read_u32_be(cresp.data()) != kActionConnect ||
        read_u32_be(cresp.data() + 4) != tid1) {
        out.failure_reason = (cancelled && cancelled()) ? "cancelled" : "connect failed";
        return out;
    }
    const std::uint64_t conn_id = read_u64_be(cresp.data() + 8);

    // 2) announce
    const std::uint32_t tid2 = random_u32();
    Bytes areq(98);
    write_u64_be(areq.data(), conn_id);
    write_u32_be(areq.data() + 8, kActionAnnounce);
    write_u32_be(areq.data() + 12, tid2);
    std::memcpy(areq.data() + 16, req.info_hash.data(), 20);
    std::memcpy(areq.data() + 36, req.peer_id.data(), 20);
    write_u64_be(areq.data() + 56, req.downloaded);
    write_u64_be(areq.data() + 64, req.left);
    write_u64_be(areq.data() + 72, req.uploaded);
    write_u32_be(areq.data() + 80, udp_event(req.event));
    write_u32_be(areq.data() + 84, 0);                       // our IP — let the tracker use the source
    write_u32_be(areq.data() + 88, random_u32());            // key
    write_u32_be(areq.data() + 92, std::uint32_t(req.numwant));
    write_u16_be(areq.data() + 96, req.port);
    if (send_udp_data(sock, areq, host, port, AddressFamily::IPv4) <= 0) { out.failure_reason = "send"; return out; }

    Bytes resp = receive_udp_sliced(sock, 2048, sender, timeout_ms, cancelled);
    if (resp.size() < 8) {
        out.failure_reason = (cancelled && cancelled()) ? "cancelled" : "no response";
        return out;
    }
    const std::uint32_t action = read_u32_be(resp.data());
    if (action == kActionError) {
        out.failure_reason.assign(resp.begin() + 8, resp.end());
        return out;
    }
    if (action != kActionAnnounce || read_u32_be(resp.data() + 4) != tid2 || resp.size() < 20) {
        out.failure_reason = "bad announce response";
        return out;
    }

    out.interval   = read_u32_be(resp.data() + 8);
    out.incomplete = read_u32_be(resp.data() + 12);
    out.complete   = read_u32_be(resp.data() + 16);
    for (std::size_t off = 20; off + 6 <= resp.size(); off += 6) {
        const std::uint8_t* b = resp.data() + off;
        std::ostringstream ip;
        ip << int(b[0]) << '.' << int(b[1]) << '.' << int(b[2]) << '.' << int(b[3]);
        out.peers.emplace_back(ip.str(), read_u16_be(b + 4));
    }
    out.success = true;
    return out;
}

} // namespace

namespace tracker_detail {

std::string build_http_announce_url(const std::string& base, const TrackerRequest& req) {
    std::ostringstream u;
    u << base << (base.find('?') == std::string::npos ? '?' : '&');
    u << "info_hash=" << url_encode_binary(req.info_hash.data(), req.info_hash.size());
    u << "&peer_id="  << url_encode_binary(req.peer_id.data(), req.peer_id.size());
    u << "&port="       << req.port;
    u << "&uploaded="   << req.uploaded;
    u << "&downloaded=" << req.downloaded;
    u << "&left="       << req.left;
    u << "&numwant="    << req.numwant;
    u << "&compact=1";
    if (req.event != TrackerEvent::None) u << "&event=" << http_event(req.event);
    return u.str();
}

TrackerResponse parse_http_response(const Bytes& body) {
    TrackerResponse out;
    auto doc = degitx::bencode::decode(std::span<const std::uint8_t>(body));
    if (!doc) { out.failure_reason = doc.error().message(); return out; }
    const degitx::bencode::Node d = doc->root();
    if (!d.is_dict()) { out.failure_reason = "not a dict"; return out; }
    if (const auto failure = d.find("failure reason"); failure) {
        out.failure_reason = std::string(failure.get_string().value_or("(not a string)"));
        return out;
    }
    // Counts and intervals are 32-bit; a value out of that range is not taken.
    auto u32 = [&](const char* key, std::uint32_t& field) {
        const auto v = d.find(key).get_integer();
        if (v && *v >= 0 && *v <= std::int64_t((std::numeric_limits<std::uint32_t>::max)()))
            field = std::uint32_t(*v);
    };
    u32("interval", out.interval);
    u32("min interval", out.min_interval);
    u32("complete", out.complete);
    u32("incomplete", out.incomplete);
    const degitx::bencode::Node p = d.find("peers");
    if (const auto compact = p.get_string()) out.peers = parse_compact_peers(*compact);
    else if (p.is_list())                     out.peers = parse_dict_peers(p);
    out.success = true;
    return out;
}

} // namespace tracker_detail

TrackerResponse announce_to_tracker(const std::string& url, const TrackerRequest& req, int timeout_ms,
                                    const TrackerCancelPredicate& cancelled) {
    if (url.rfind("udp://", 0) == 0)  return announce_udp(url, req, timeout_ms, cancelled);
    // We have no TLS for trackers yet. Skip https:// rather than speaking cleartext
    // HTTP to port 443 — that never works and would leak info_hash/peer_id in the
    // clear (H11). Re-enable once a real TLS stream is wired in.
    if (url.rfind("https://", 0) == 0) {
        TrackerResponse out; out.failure_reason = "https trackers not supported (no TLS)";
        return out;
    }
    if (url.rfind("http://", 0) == 0) return announce_http(url, req, timeout_ms, cancelled);
    TrackerResponse out;
    out.failure_reason = "unsupported tracker scheme";
    return out;
}

// ---- TrackerAnnouncer ----

TrackerAnnouncer::TrackerAnnouncer(std::vector<std::string> trackers, Poster poster, int timeout_ms)
    : trackers_(std::move(trackers)), poster_(std::move(poster)), timeout_ms_(timeout_ms) {}

TrackerAnnouncer::~TrackerAnnouncer() { stop(); }

void TrackerAnnouncer::announce(const TrackerRequest& req, PeerCallback on_peers) {
    for (const std::string& url : trackers_) {
        {
            std::lock_guard<std::mutex> lk(mutex_);
            if (stopping_) return;
            ++inflight_;
        }
        std::thread([this, url, req, on_peers] {
            TrackerResponse resp = announce_to_tracker(url, req, timeout_ms_);
            if (resp.success)
                DEGITX_LOG_DEBUG(kLogBtTracker, "← {}: {} peers, interval {}s", url,
                                 resp.peers.size(), resp.interval);
            else
                DEGITX_LOG_DEBUG(kLogBtTracker, "✗ {}: {}", url, resp.failure_reason);
            {
                std::lock_guard<std::mutex> lk(mutex_);
                if (!stopping_ && resp.success && poster_) {
                    // Honour the tracker's requested re-announce cadence (clamped to a
                    // sane 1 min..1 h) so we don't get rate-limited/banned (H13).
                    std::uint32_t interval = (std::max)(resp.interval, resp.min_interval);
                    if (interval == 0) interval = 1800;
                    interval = std::min<std::uint32_t>(std::max<std::uint32_t>(interval, 60), 3600);
                    poster_([on_peers, peers = resp.peers, interval] { on_peers(peers, interval); });
                }
                --inflight_;
                // Notify while still holding the lock: once inflight_ hits zero a waiting
                // stop() may return and the announcer be destroyed, taking drain_cv_ with it.
                drain_cv_.notify_all();
            }
        }).detach();
    }
}

void TrackerAnnouncer::stop() {
    std::unique_lock<std::mutex> lk(mutex_);
    stopping_ = true;
    drain_cv_.wait(lk, [this] { return inflight_ == 0; });
}

} // namespace librats::bittorrent
