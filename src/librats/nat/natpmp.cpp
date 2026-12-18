/**
 * @file natpmp.cpp
 * @brief NAT-PMP (RFC 6886) client implementation
 */

#include "librats/nat/natpmp.h"
#include "librats/core/address.h"
#include "librats/core/log.h"

#include <degitx/core/byte_io.hpp>
#include <degitx/net/interfaces.hpp>

#include <algorithm>
#include <optional>
#include <span>

namespace librats {

namespace {

// NAT-PMP opcodes
constexpr uint8_t OP_EXTERNAL_IP = 0;
constexpr uint8_t OP_MAP_UDP     = 1;
constexpr uint8_t OP_MAP_TCP     = 2;
constexpr uint8_t OP_RESPONSE_BIT = 0x80;

// Retransmission schedule (ms). RFC 6886 doubles from 250ms; we cap retries to
// stay responsive while still tolerating a couple of dropped UDP packets.
const int kRetryTimeouts[] = { 250, 500, 1000 };

uint8_t map_opcode(PortMapProtocol p) {
    return p == PortMapProtocol::UDP ? OP_MAP_UDP : OP_MAP_TCP;
}

// Translate a NAT-PMP result code into a readable message (RFC 6886 §3.5).
const char* result_message(uint16_t code) {
    switch (code) {
        case 0: return "success";
        case 1: return "unsupported version";
        case 2: return "not authorized / refused";
        case 3: return "network failure";
        case 4: return "out of resources";
        case 5: return "unsupported opcode";
        default: return "unknown error";
    }
}

/// What every reply starts with (RFC 6886 §3.5): [version][op][result:u16][epoch:u32].
/// The result code of a reply to `op`, with `in` left at the body; nullopt for
/// anything else.
std::optional<uint16_t> read_reply_header(degitx::ByteReader& in, uint8_t op) {
    const auto version  = in.read_be<uint8_t>();
    const auto reply_op = in.read_be<uint8_t>();
    const auto result   = in.read_be<uint16_t>();
    if (!in.skip(4) || *version != NATPMP_VERSION || *reply_op != (op | OP_RESPONSE_BIT))
        return std::nullopt;
    return result;
}

struct ExternalAddressReply {
    uint16_t  result = 0;
    IpAddress ip;         ///< meaningful when `result` is 0
};
std::optional<ExternalAddressReply> parse_external_address(std::span<const uint8_t> datagram) {
    degitx::ByteReader in(std::as_bytes(datagram));
    const auto result = read_reply_header(in, OP_EXTERNAL_IP);
    const auto ip     = in.read_be<uint32_t>();
    if (!result || !ip) return std::nullopt;
    return ExternalAddressReply{*result, IpAddress::v4(*ip)};
}

struct MapReply {
    uint16_t result        = 0;
    uint16_t internal_port = 0;
    uint16_t external_port = 0;
    uint32_t lifetime      = 0;
};
std::optional<MapReply> parse_map_reply(std::span<const uint8_t> datagram, uint8_t op) {
    degitx::ByteReader in(std::as_bytes(datagram));
    const auto result        = read_reply_header(in, op);
    const auto internal_port = in.read_be<uint16_t>();
    const auto external_port = in.read_be<uint16_t>();
    const auto lifetime      = in.read_be<uint32_t>();
    if (!result || !internal_port || !external_port || !lifetime) return std::nullopt;
    return MapReply{*result, *internal_port, *external_port, *lifetime};
}

} // anonymous namespace

NatPmpClient::NatPmpClient() = default;

NatPmpClient::~NatPmpClient() {
    stop();
}

void NatPmpClient::add_mapping(PortMapProtocol protocol, uint16_t internal_port, uint16_t external_port) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& m : mappings_) {
        if (m.protocol == protocol && m.internal_port == internal_port) {
            return; // already registered
        }
    }
    Mapping m;
    m.protocol = protocol;
    m.internal_port = internal_port;
    m.external_port = external_port == 0 ? internal_port : external_port;
    mappings_.push_back(m);
    DEGITX_LOG_DEBUG(kLogNatpmp, "Registered mapping {} internal={} external={}",
                     to_string(protocol), internal_port, m.external_port);
    // If the worker is already running, wake it up to install the new mapping.
    // wake_worker_ must be set under cv_mutex_ (the mutex the worker waits on) so
    // the notification can't be lost in the gap between the worker evaluating its
    // wait predicate and actually blocking.
    if (running_.load()) {
        {
            std::lock_guard<std::mutex> lk(cv_mutex_);
            wake_worker_ = true;
        }
        cv_.notify_all();
    }
}

std::string NatPmpClient::external_ip() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return external_ip_;
}

bool NatPmpClient::start() {
    if (running_.exchange(true)) {
        return false;
    }
    stop_requested_.store(false);
    worker_ = std::thread(&NatPmpClient::worker_loop, this);
    return true;
}

void NatPmpClient::stop() {
    // Guard idempotency on stop_requested_, NOT running_: the worker clears
    // running_ itself when gateway discovery fails (see worker_loop), so gating
    // the join on running_ would skip it and leave the thread joinable —
    // destroying it then calls std::terminate ("terminate called without an
    // active exception").
    if (stop_requested_.exchange(true)) {
        return;
    }
    {
        // Take cv_mutex_ before notifying so a worker about to sleep can't miss the
        // stop request (same lost-wakeup hazard as add_mapping).
        std::lock_guard<std::mutex> lk(cv_mutex_);
        wake_worker_ = true;
    }
    cv_.notify_all();
    wakeup_.signal();  // unblock an in-flight gateway receive so the join is immediate
    if (worker_.joinable()) {
        worker_.join();
    }
    running_.store(false);
}

void NatPmpClient::notify(const Mapping& m, bool success, const std::string& error) {
    if (!callback_) return;
    PortMapResult r;
    r.transport = PortMapTransport::NatPMP;
    r.protocol = m.protocol;
    r.success = success;
    r.internal_port = m.internal_port;
    r.external_port = m.external_port;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        r.external_ip = external_ip_;
    }
    r.error = error;
    callback_(r);
}

std::optional<IpAddress> likely_gateway(const degitx::net::InterfaceAddress& address) {
    const IpAddress ip = address.ip;
    // A prefix of 31 or 32 bits is a point-to-point link; 0 is an unknown one.
    if (!ip.is_v4() || ip.is_loopback() || ip.is_link_local() || address.prefix_length == 0 ||
        address.prefix_length > 30)
        return std::nullopt;
    const uint32_t network = ip.v4_value() & (~uint32_t{0} << (32 - address.prefix_length));
    const IpAddress first = IpAddress::v4(network + 1);
    if (first == ip) return std::nullopt;  // that is this host
    return first;
}

// The routers of the default routes, then a guess for each interface: the routing table
// cannot be read everywhere (iOS), and behind a VPN its default route is not the way to
// the router that does the port mapping.
static std::vector<IpAddress> gateway_candidates() {
    std::vector<IpAddress> candidates;
    const auto add = [&candidates](const IpAddress& ip) {
        if (ip.is_v4() && std::find(candidates.begin(), candidates.end(), ip) == candidates.end())
            candidates.push_back(ip);
    };
    if (const auto gateways = degitx::net::default_gateways()) {
        for (const IpAddress& ip : *gateways) add(ip);
    } else {
        DEGITX_LOG_DEBUG(kLogNatpmp, "{}", gateways.error().message());
    }
    if (const auto interfaces = degitx::net::network_interfaces()) {
        for (const auto& nic : *interfaces) {
            if (!nic.up) continue;
            for (const auto& address : nic.addresses)
                if (const auto ip = likely_gateway(address)) add(*ip);
        }
    }
    return candidates;
}

bool NatPmpClient::ensure_gateway() {
    std::vector<IpAddress> candidates;
    if (forced_gateway_.empty()) {
        candidates = gateway_candidates();
    } else if (const auto forced = IpAddress::parse(forced_gateway_)) {
        candidates.push_back(*forced);
    } else {
        DEGITX_LOG_ERROR(kLogNatpmp, "The configured gateway is not an address: '{}'",
                         forced_gateway_);
        return false;
    }

    if (candidates.empty()) {
        DEGITX_LOG_WARN(kLogNatpmp, "No gateway candidates found for NAT-PMP");
        return false;
    }

    // Probe each candidate with an external-IP request; the first that answers
    // becomes our gateway. If none answer, fall back to the first candidate so
    // we still attempt a mapping (some routers only reply to MAP requests).
    for (const auto& gw : candidates) {
        socket_t sock = create_udp_socket(0, "", AddressFamily::IPv4);
        if (!is_valid_socket(sock)) continue;

        std::vector<uint8_t> req = { NATPMP_VERSION, OP_EXTERNAL_IP };
        bool answered = false;
        for (int timeout : kRetryTimeouts) {
            if (stop_requested_.load()) { close_socket(sock); return false; }
            if (send_udp_data(sock, req, Address{gw, NATPMP_PORT}, AddressFamily::IPv4) < 0) break;
            Address from;
            auto resp = receive_udp_data(sock, 64, from, timeout, wakeup_.fd());
            const auto reply = parse_external_address(resp);
            if (!reply || from.ip != gw) continue;
            if (reply->result == 0) {
                std::lock_guard<std::mutex> lock(mutex_);
                external_ip_ = reply->ip.to_string();
            }
            answered = true;
            break;
        }
        close_socket(sock);

        if (answered) {
            std::lock_guard<std::mutex> lock(mutex_);
            gateway_ = gw;
            DEGITX_LOG_INFO(kLogNatpmp, "NAT-PMP gateway responding at {}{}", gw.to_string(),
                            (external_ip_.empty() ? "" : " (external IP " + external_ip_ + ")"));
            return true;
        }
    }

    // Nobody answered the external-IP probe — keep the first candidate to try MAP.
    {
        std::lock_guard<std::mutex> lock(mutex_);
        gateway_ = candidates.front();
    }
    DEGITX_LOG_DEBUG(kLogNatpmp, "No NAT-PMP external-IP reply; will still try MAP against {}",
                     candidates.front().to_string());
    return true;
}

bool NatPmpClient::request_external_ip(socket_t sock) {
    std::optional<IpAddress> gw;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        gw = gateway_;
    }
    if (!gw) return false;
    const Address to{*gw, NATPMP_PORT};

    std::vector<uint8_t> req = { NATPMP_VERSION, OP_EXTERNAL_IP };
    for (int timeout : kRetryTimeouts) {
        if (stop_requested_.load()) return false;
        if (send_udp_data(sock, req, to, AddressFamily::IPv4) < 0) return false;
        Address from;
        auto resp = receive_udp_data(sock, 64, from, timeout, wakeup_.fd());
        const auto reply = parse_external_address(resp);
        if (!reply || reply->result != 0 || from.ip != *gw) continue;
        std::lock_guard<std::mutex> lock(mutex_);
        external_ip_ = reply->ip.to_string();
        return true;
    }
    return false;
}

bool NatPmpClient::send_map_request(socket_t sock, Mapping& m, bool remove) {
    std::optional<IpAddress> gw;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        gw = gateway_;
    }
    if (!gw) return false;
    const Address to{*gw, NATPMP_PORT};

    const uint32_t lifetime = remove ? 0 : lease_duration_;
    const uint16_t requested_external = remove ? 0 : m.external_port;

    std::vector<uint8_t> req;
    req.push_back(NATPMP_VERSION);
    req.push_back(map_opcode(m.protocol));
    degitx::append_be(req, uint16_t{0}); // reserved
    degitx::append_be<uint16_t>(req, m.internal_port);
    degitx::append_be<uint16_t>(req, requested_external);
    degitx::append_be<uint32_t>(req, lifetime);

    if (remove) {
        // Best-effort teardown. A NAT-PMP delete is just a MAP request with lifetime 0;
        // we deliberately do NOT wait for the reply. stop() has already signalled the
        // wakeup pipe so the worker exits promptly (tests churn through open/close
        // cycles): a blocking receive here would either return instantly (confirming
        // nothing) or, if the pipe were drained, stall for the full retransmit timeout
        // when the gateway is silent. So we send the datagram twice — to ride out UDP
        // loss — and return immediately. The lease caps the mapping lifetime as a
        // backstop if both packets are lost.
        bool sent = false;
        for (int i = 0; i < 2; ++i) {
            if (send_udp_data(sock, req, to, AddressFamily::IPv4) >= 0) sent = true;
        }
        if (sent) {
            DEGITX_LOG_INFO(kLogNatpmp, "NAT-PMP delete request sent (best-effort) for {} port {}",
                            to_string(m.protocol), m.internal_port);
        }
        return sent;
    }

    for (int timeout : kRetryTimeouts) {
        if (stop_requested_.load()) return false;
        if (send_udp_data(sock, req, to, AddressFamily::IPv4) < 0) return false;

        Address from;
        auto resp = receive_udp_data(sock, 64, from, timeout, wakeup_.fd());
        const auto reply = parse_map_reply(resp, map_opcode(m.protocol));
        if (!reply || from.ip != *gw) continue;
        if (reply->internal_port != m.internal_port) continue; // not our mapping

        if (reply->result != 0) {
            std::string err = result_message(reply->result);
            DEGITX_LOG_WARN(kLogNatpmp, "NAT-PMP map {} port {} failed: {}", to_string(m.protocol),
                            m.internal_port, err);
            notify(m, false, err);
            return false;
        }

        const uint32_t granted_lifetime = reply->lifetime;
        m.external_port = reply->external_port;
        m.active = true;
        // Refresh at half the granted lifetime (RFC 6886 §3.3.1 recommendation).
        uint32_t refresh = granted_lifetime > 0 ? granted_lifetime / 2 : lease_duration_ / 2;
        if (refresh < 30) refresh = 30;
        m.expires = std::chrono::steady_clock::now() + std::chrono::seconds(refresh);

        DEGITX_LOG_INFO(kLogNatpmp, "NAT-PMP mapped {} internal {} -> external {} (lease {}s)",
                        to_string(m.protocol), m.internal_port, m.external_port,
                        granted_lifetime);
        notify(m, true, "");
        return true;
    }

    DEGITX_LOG_DEBUG(kLogNatpmp, "NAT-PMP map request timed out for port {}", m.internal_port);
    return false;
}

void NatPmpClient::remove_all_mappings() {
    socket_t sock = create_udp_socket(0, "", AddressFamily::IPv4);
    if (!is_valid_socket(sock)) return;
    std::vector<Mapping> snapshot;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        snapshot = mappings_;
    }
    for (auto& m : snapshot) {
        if (m.active) {
            send_map_request(sock, m, /*remove=*/true);
        }
    }
    close_socket(sock);
}

void NatPmpClient::worker_loop() {
    DEGITX_LOG_DEBUG(kLogNatpmp, "NAT-PMP worker started");

    if (!ensure_gateway()) {
        DEGITX_LOG_WARN(kLogNatpmp, "NAT-PMP disabled: no usable gateway");
        running_.store(false);
        return;
    }

    while (!stop_requested_.load()) {
        socket_t sock = create_udp_socket(0, "", AddressFamily::IPv4);
        if (!is_valid_socket(sock)) {
            DEGITX_LOG_ERROR(kLogNatpmp, "Failed to create NAT-PMP UDP socket");
            break;
        }

        request_external_ip(sock);

        // Install / refresh any mapping that needs it.
        auto now = std::chrono::steady_clock::now();
        std::vector<size_t> indices;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (size_t i = 0; i < mappings_.size(); ++i) {
                if (!mappings_[i].active || mappings_[i].expires <= now) {
                    indices.push_back(i);
                }
            }
        }
        for (size_t idx : indices) {
            if (stop_requested_.load()) break;
            Mapping local;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (idx >= mappings_.size()) continue;
                local = mappings_[idx];
            }
            bool ok = send_map_request(sock, local, /*remove=*/false);
            std::lock_guard<std::mutex> lock(mutex_);
            if (idx < mappings_.size() && ok) {
                mappings_[idx].external_port = local.external_port;
                mappings_[idx].active = local.active;
                mappings_[idx].expires = local.expires;
            }
        }

        close_socket(sock);

        // Sleep until the soonest refresh is due (or a default poll interval).
        auto next_wake = std::chrono::steady_clock::now() + std::chrono::seconds(lease_duration_ / 2);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const auto& m : mappings_) {
                if (m.active && m.expires < next_wake) {
                    next_wake = m.expires;
                }
            }
        }

        std::unique_lock<std::mutex> lk(cv_mutex_);
        cv_.wait_until(lk, next_wake, [this] { return stop_requested_.load() || wake_worker_; });
        wake_worker_ = false;
    }

    // Clean up mappings on the way out.
    remove_all_mappings();
    DEGITX_LOG_DEBUG(kLogNatpmp, "NAT-PMP worker stopped");
}

} // namespace librats
