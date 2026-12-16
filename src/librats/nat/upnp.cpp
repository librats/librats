/**
 * @file upnp.cpp
 * @brief UPnP IGD port mapping client implementation
 */

#include "librats/nat/upnp.h"
#include "librats/core/socket.h"
#include "librats/util/http.h"
#include "librats/util/logger.h"

#include <degitx/core/random.hpp>
#include <degitx/sys/random.hpp>

#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <cctype>
#include <sstream>

#define LOG_UPNP_DEBUG(message) LOG_DEBUG("upnp", message)
#define LOG_UPNP_INFO(message)  LOG_INFO("upnp", message)
#define LOG_UPNP_WARN(message)  LOG_WARN("upnp", message)
#define LOG_UPNP_ERROR(message) LOG_ERROR("upnp", message)

namespace librats {

namespace {

// Service types we know how to drive, in preference order.
const char* kWantedServices[] = {
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
};

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

// Case-insensitive search for `needle` in `haystack` starting at `from`.
size_t ifind(const std::string& haystack, const std::string& needle, size_t from = 0) {
    auto it = std::search(haystack.begin() + static_cast<std::ptrdiff_t>(from), haystack.end(), needle.begin(), needle.end(),
                          [](char a, char b) { return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b)); });
    if (it == haystack.end()) return std::string::npos;
    return static_cast<size_t>(it - haystack.begin());
}

// Determine which local IPv4 address the OS would use to reach `dest_ip`.
std::string local_ip_for_destination(const std::string& dest_ip, uint16_t dest_port) {
    socket_t s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (!is_valid_socket(s)) return "";
    struct sockaddr_in dest;
    std::memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    dest.sin_port = htons(dest_port);
    inet_pton(AF_INET, dest_ip.c_str(), &dest.sin_addr);

    std::string result;
    if (::connect(s, reinterpret_cast<struct sockaddr*>(&dest), sizeof(dest)) == 0) {
        struct sockaddr_in local;
        socklen_t len = sizeof(local);
        if (::getsockname(s, reinterpret_cast<struct sockaddr*>(&local), &len) == 0) {
            char ip[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &local.sin_addr, ip, sizeof(ip))) {
                result = ip;
            }
        }
    }
    close_socket(s);
    return result;
}

// One blocking HTTP exchange with an IGD (or, during discovery, with whatever
// answered our SSDP search). `extra_headers` must each end with CRLF.
//
// `interrupt_fd` is watched alongside the socket so a read can be abandoned the
// moment stop() signals; pass RATS_INVALID_SOCKET for requests that must still
// complete during shutdown (removing our mappings). Returns false on transport
// failure.
bool http_request(const std::string& host, uint16_t port, const std::string& method,
                  const std::string& path, const std::string& extra_headers,
                  const std::string& body, int& status_code, std::string& response_body,
                  socket_t interrupt_fd = RATS_INVALID_SOCKET) {
    http::Request req;
    req.host = host;
    req.port = port;
    req.method = method;
    req.path = path;
    req.extra_headers = extra_headers;
    req.body = body;

    // A LAN device that has anything to say says it at once; the generous budget is
    // only there for a router busy rebuilding its mapping table.
    http::Options opt;
    opt.connect_timeout_ms = 10000;
    opt.read_timeout_ms = 4000;
    opt.total_timeout_ms = 10000;
    opt.max_body_bytes = 256 * 1024;  // sanity cap for IGD descriptions
    opt.interrupt_fd = interrupt_fd;

    http::Response resp;
    if (!http::request(req, opt, resp)) return false;

    status_code = resp.status;
    response_body = std::move(resp.body);
    return true;
}

} // anonymous namespace

namespace upnp_detail {

std::string extract_xml_tag(const std::string& xml, const std::string& tag, size_t from) {
    std::string open = "<" + tag;
    size_t s = ifind(xml, open, from);
    if (s == std::string::npos) return "";
    size_t gt = xml.find('>', s);
    if (gt == std::string::npos) return "";
    std::string close = "</" + tag + ">";
    size_t e = ifind(xml, close, gt + 1);
    if (e == std::string::npos) return "";
    std::string value = xml.substr(gt + 1, e - gt - 1);
    // trim whitespace
    size_t b = value.find_first_not_of(" \t\r\n");
    size_t en = value.find_last_not_of(" \t\r\n");
    if (b == std::string::npos) return "";
    return value.substr(b, en - b + 1);
}

bool parse_http_url(const std::string& url, std::string& host, uint16_t& port, std::string& path) {
    http::Url parsed;
    // UPnP control URLs are plain http; anything else (an https device description,
    // a garbled LOCATION header) is not something we can drive.
    if (!http::parse_url(url, parsed) || parsed.scheme != "http") return false;
    host = parsed.host;
    port = parsed.port;
    path = parsed.path;
    return true;
}

std::string resolve_control_url(std::string control_url, std::string url_base,
                                const std::string& desc_host, uint16_t desc_port) {
    if (control_url.empty()) return "";

    // Already absolute.
    if (to_lower(control_url).compare(0, 7, "http://") == 0) {
        return control_url;
    }

    // Ensure a leading slash so we can append to an authority.
    if (control_url.front() != '/') control_url = "/" + control_url;

    if (!url_base.empty()) {
        // <URLBase> is typically http://host:port[/]; drop a trailing slash so we
        // don't produce a doubled "//" when joining with the rooted control path.
        if (url_base.back() == '/') url_base.pop_back();
        return url_base + control_url;
    }

    // Fall back to the host the description itself was fetched from.
    return "http://" + desc_host + ":" + std::to_string(desc_port) + control_url;
}

} // namespace upnp_detail

UpnpClient::UpnpClient() = default;

UpnpClient::~UpnpClient() {
    stop();
}

void UpnpClient::add_mapping(PortMapProtocol protocol, uint16_t internal_port, uint16_t external_port,
                             const std::string& description) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& m : mappings_) {
        if (m.protocol == protocol && m.internal_port == internal_port) {
            return;
        }
    }
    Mapping m;
    m.protocol = protocol;
    m.internal_port = internal_port;
    m.external_port = external_port == 0 ? internal_port : external_port;
    m.description = description;
    mappings_.push_back(m);
    LOG_UPNP_DEBUG("Registered mapping " << to_string(protocol) << " internal=" << internal_port
                   << " external=" << m.external_port);
    // Wake the worker to install the new mapping immediately. wake_worker_ must be
    // set under cv_mutex_ (the mutex the worker waits on) so the notification can't
    // be lost in the gap between the worker evaluating its predicate and blocking.
    if (running_.load()) {
        {
            std::lock_guard<std::mutex> lk(cv_mutex_);
            wake_worker_ = true;
        }
        cv_.notify_all();
    }
}

std::string UpnpClient::external_ip() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return external_ip_;
}

bool UpnpClient::start() {
    if (running_.exchange(true)) {
        return false;
    }
    stop_requested_.store(false);
    worker_ = std::thread(&UpnpClient::worker_loop, this);
    return true;
}

void UpnpClient::stop() {
    // Guard idempotency on stop_requested_, NOT running_: the worker clears
    // running_ itself when discovery fails (see worker_loop), so gating the join
    // on running_ would skip it and leave the thread joinable — destroying it
    // then calls std::terminate ("terminate called without an active exception").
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
    wakeup_.signal();  // unblock an in-flight SSDP receive so the join is immediate
    if (worker_.joinable()) {
        worker_.join();
    }
    running_.store(false);
}

void UpnpClient::notify(const Mapping& m, bool success, const std::string& error) {
    if (!callback_) return;
    PortMapResult r;
    r.transport = PortMapTransport::UPnP;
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

bool UpnpClient::discover_device(Device& out) {
    socket_t sock = create_udp_socket(0, "", AddressFamily::IPv4);
    if (!is_valid_socket(sock)) {
        LOG_UPNP_ERROR("Failed to create SSDP socket");
        return false;
    }

    // SSDP M-SEARCH. MX=2 asks devices to spread responses over up to 2 seconds.
    // Search for several targets: IGD v1/v2 directly, and the generic root-device
    // target (some routers only answer the latter). We then validate the WAN
    // service from each device description, so over-broad replies are harmless.
    static const char* kSearchTargets[] = {
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "upnp:rootdevice",
    };
    std::vector<std::vector<uint8_t>> payloads;
    for (const char* st : kSearchTargets) {
        std::string msearch =
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "MX: 2\r\n"
            "ST: " + std::string(st) + "\r\n"
            "\r\n";
        payloads.emplace_back(msearch.begin(), msearch.end());
    }

    bool found = false;
    std::vector<std::string> tried; // device descriptions already fetched this run
    // Send a few bursts (UDP is lossy) and harvest responses for a few seconds.
    for (int attempt = 0; attempt < 3 && !found && !stop_requested_.load(); ++attempt) {
        for (const auto& payload : payloads) {
            send_udp_data(sock, payload, SSDP_MULTICAST_ADDR, SSDP_PORT, AddressFamily::IPv4);
        }

        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (std::chrono::steady_clock::now() < deadline && !stop_requested_.load()) {
            Address from;
            auto resp = receive_udp_data(sock, 2048, from, 1000, wakeup_.fd());
            if (resp.empty()) continue;

            std::string text(reinterpret_cast<const char*>(resp.data()), resp.size());
            size_t loc = ifind(text, "location:");
            if (loc == std::string::npos) continue;
            size_t value_start = loc + std::string("location:").size();
            size_t line_end = text.find("\r\n", value_start);
            std::string location = text.substr(value_start, line_end - value_start);
            // trim
            size_t b = location.find_first_not_of(" \t");
            size_t e = location.find_last_not_of(" \t\r\n");
            if (b == std::string::npos) continue;
            location = location.substr(b, e - b + 1);

            // The broadened search may surface non-IGD root devices and duplicate
            // replies; fetch each unique description at most once.
            if (std::find(tried.begin(), tried.end(), location) != tried.end()) continue;
            tried.push_back(location);

            std::string local_ip = local_ip_for_destination(from.ip.to_string(), from.port);
            LOG_UPNP_DEBUG("SSDP reply from " << from.ip.to_string() << " location=" << location);
            if (fetch_description(location, local_ip, out)) {
                found = true;
                break;
            }
        }
    }

    close_socket(sock);
    return found;
}

bool UpnpClient::fetch_description(const std::string& location, const std::string& local_ip, Device& out) {
    std::string host, path;
    uint16_t port = 0;
    if (!upnp_detail::parse_http_url(location, host, port, path)) {
        return false;
    }

    int status = 0;
    std::string body;
    // Watched by the read: SSDP answers come from arbitrary LAN devices (a TV, a
    // printer, a cast box), and one of those holding the connection open must not
    // outlive stop().
    if (!http_request(host, port, "GET", path, "", "", status, body, wakeup_.fd()) || status != 200) {
        LOG_UPNP_DEBUG("Failed to fetch device description from " << location << " (status " << status << ")");
        return false;
    }

    // Find a usable WAN connection service and its control URL.
    std::string service_type, control_url;
    size_t pos = 0;
    while (true) {
        size_t svc_start = ifind(body, "<service", pos);
        if (svc_start == std::string::npos) break;
        size_t svc_end = ifind(body, "</service>", svc_start);
        if (svc_end == std::string::npos) break;
        std::string segment = body.substr(svc_start, svc_end - svc_start);
        std::string type = upnp_detail::extract_xml_tag(segment, "serviceType");
        for (const char* wanted : kWantedServices) {
            if (to_lower(type) == to_lower(wanted)) {
                std::string ctrl = upnp_detail::extract_xml_tag(segment, "controlURL");
                if (!ctrl.empty()) {
                    service_type = type;
                    control_url = ctrl;
                }
                break;
            }
        }
        if (!service_type.empty()) break;
        pos = svc_end + 1;
    }

    if (service_type.empty() || control_url.empty()) {
        LOG_UPNP_DEBUG("No WAN connection service found at " << location);
        return false;
    }

    // Resolve control URL (absolute, root-relative or relative to <URLBase>).
    std::string control_absolute = upnp_detail::resolve_control_url(
        control_url, upnp_detail::extract_xml_tag(body, "URLBase"), host, port);

    std::string c_host, c_path;
    uint16_t c_port = 0;
    if (!upnp_detail::parse_http_url(control_absolute, c_host, c_port, c_path)) {
        return false;
    }

    out.control_url = control_absolute;
    out.service_type = service_type;
    out.control_host = c_host;
    out.control_port = c_port;
    out.control_path = c_path;
    out.local_ip = !local_ip.empty() ? local_ip : local_ip_for_destination(c_host, c_port);

    LOG_UPNP_INFO("Found UPnP IGD: service=" << service_type << " control=" << control_absolute
                  << " localIP=" << out.local_ip);
    return out.valid();
}

bool UpnpClient::soap_action(const Device& dev, const std::string& action,
                             const std::string& body_args, std::string& response_body,
                             int* upnp_error) {
    if (upnp_error) *upnp_error = 0;

    std::ostringstream soap;
    soap << "<?xml version=\"1.0\"?>\r\n"
         << "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
         << "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
         << "<s:Body><u:" << action << " xmlns:u=\"" << dev.service_type << "\">"
         << body_args
         << "</u:" << action << "></s:Body></s:Envelope>";
    std::string body = soap.str();

    std::ostringstream headers;
    headers << "Content-Type: text/xml; charset=\"utf-8\"\r\n"
            << "SOAPAction: \"" << dev.service_type << "#" << action << "\"\r\n";

    int status = 0;
    if (!http_request(dev.control_host, dev.control_port, "POST", dev.control_path,
                      headers.str(), body, status, response_body)) {
        return false;
    }

    // UPnP faults are carried in a SOAP body that typically rides on HTTP 500, but
    // some routers answer 200 with a fault too. Parse the body regardless of status.
    std::string err_code = upnp_detail::extract_xml_tag(response_body, "errorCode");
    if (!err_code.empty()) {
        int code = std::atoi(err_code.c_str());
        if (upnp_error) *upnp_error = code;
        LOG_UPNP_DEBUG("SOAP " << action << " returned status " << status
                       << " upnp errorCode " << code);
        return false;
    }

    if (status != 200) {
        LOG_UPNP_DEBUG("SOAP " << action << " returned status " << status);
        return false;
    }
    return true;
}

bool UpnpClient::add_port_mapping(const Device& dev, Mapping& m) {
    // A few routers reject the requested external port (718 conflict / 501 action
    // failed) or only accept permanent leases (725). Mirror libtorrent: retry with
    // a fresh random external port on conflict, and drop to a permanent lease on
    // 725, instead of giving up on the first error.
    static constexpr int kMaxAttempts = 6;
    int last_error = 0;

    for (int attempt = 0; attempt < kMaxAttempts && !stop_requested_.load(); ++attempt) {
        const uint32_t lease = permanent_lease_only_ ? 0 : lease_duration_;

        std::ostringstream args;
        args << "<NewRemoteHost></NewRemoteHost>"
             << "<NewExternalPort>" << m.external_port << "</NewExternalPort>"
             << "<NewProtocol>" << to_string(m.protocol) << "</NewProtocol>"
             << "<NewInternalPort>" << m.internal_port << "</NewInternalPort>"
             << "<NewInternalClient>" << dev.local_ip << "</NewInternalClient>"
             << "<NewEnabled>1</NewEnabled>"
             << "<NewPortMappingDescription>" << m.description << "</NewPortMappingDescription>"
             << "<NewLeaseDuration>" << lease << "</NewLeaseDuration>";

        std::string resp;
        int upnp_error = 0;
        if (soap_action(dev, "AddPortMapping", args.str(), resp, &upnp_error)) {
            m.active = true;
            uint32_t refresh = lease > 0 ? lease / 2 : 1800;
            if (refresh < 60) refresh = 60;
            m.expires = std::chrono::steady_clock::now() + std::chrono::seconds(refresh);

            LOG_UPNP_INFO("UPnP mapped " << to_string(m.protocol) << " external " << m.external_port
                          << " -> " << dev.local_ip << ":" << m.internal_port
                          << " (lease " << lease << "s)");
            notify(m, true, "");
            return true;
        }

        last_error = upnp_error;

        if (upnp_error == 725 && !permanent_lease_only_) {
            // IGD only supports permanent leases: switch and retry immediately.
            LOG_UPNP_DEBUG("IGD supports permanent leases only; retrying without a lease");
            permanent_lease_only_ = true;
            continue;
        }

        if (upnp_error == 718 || upnp_error == 501) {
            // External port conflicts with an existing mapping (some routers report
            // 501 Action Failed instead): pick another port and retry.
            // thread_local: a plain static generator raced between mapping threads.
            static thread_local degitx::Xoshiro256PlusPlus rng{degitx::sys::secure_random_u64()};
            const uint16_t new_port = degitx::uniform_int<uint16_t>(rng, 49152, 65535);
            LOG_UPNP_DEBUG("External port " << m.external_port << " conflicts (error " << upnp_error
                           << "); retrying with " << new_port);
            m.external_port = new_port;
            continue;
        }

        // Any other error is not retryable.
        break;
    }

    std::string err = "AddPortMapping failed";
    if (last_error) err += " (UPnP error " + std::to_string(last_error) + ")";
    LOG_UPNP_WARN("UPnP " << err << " for " << to_string(m.protocol) << " port " << m.internal_port);
    notify(m, false, err);
    return false;
}

bool UpnpClient::delete_port_mapping(const Device& dev, const Mapping& m) {
    std::ostringstream args;
    args << "<NewRemoteHost></NewRemoteHost>"
         << "<NewExternalPort>" << m.external_port << "</NewExternalPort>"
         << "<NewProtocol>" << to_string(m.protocol) << "</NewProtocol>";
    std::string resp;
    bool ok = soap_action(dev, "DeletePortMapping", args.str(), resp);
    if (ok) {
        LOG_UPNP_INFO("UPnP removed mapping " << to_string(m.protocol) << " external " << m.external_port);
    }
    return ok;
}

bool UpnpClient::query_external_ip(const Device& dev) {
    std::string resp;
    if (!soap_action(dev, "GetExternalIPAddress", "", resp)) {
        return false;
    }
    std::string ip = upnp_detail::extract_xml_tag(resp, "NewExternalIPAddress");
    if (!ip.empty()) {
        std::lock_guard<std::mutex> lock(mutex_);
        external_ip_ = ip;
        LOG_UPNP_INFO("UPnP external IP: " << ip);
        return true;
    }
    return false;
}

void UpnpClient::remove_all_mappings(const Device& dev) {
    std::vector<Mapping> snapshot;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        snapshot = mappings_;
    }
    for (const auto& m : snapshot) {
        if (m.active) {
            delete_port_mapping(dev, m);
        }
    }
}

void UpnpClient::worker_loop() {
    LOG_UPNP_DEBUG("UPnP worker started");

    Device dev;
    if (!discover_device(dev)) {
        LOG_UPNP_WARN("UPnP disabled: no Internet Gateway Device found");
        running_.store(false);
        return;
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        device_ = dev;
        device_found_ = true;
    }

    query_external_ip(dev);

    while (!stop_requested_.load()) {
        auto now = std::chrono::steady_clock::now();

        // Install / refresh mappings that are due.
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
            bool ok = add_port_mapping(dev, local);
            std::lock_guard<std::mutex> lock(mutex_);
            if (idx < mappings_.size() && ok) {
                mappings_[idx].active = local.active;
                mappings_[idx].expires = local.expires;
                mappings_[idx].external_port = local.external_port;
            }
        }

        // Sleep until the soonest refresh (default: lease/2).
        auto next_wake = std::chrono::steady_clock::now() +
                         std::chrono::seconds(lease_duration_ > 0 ? lease_duration_ / 2 : 1800);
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

    remove_all_mappings(dev);
    LOG_UPNP_DEBUG("UPnP worker stopped");
}

} // namespace librats
