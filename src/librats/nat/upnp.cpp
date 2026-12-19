#include "librats/nat/upnp.h"

#include "librats/core/log.h"

#include <degitx/async/offload.hpp>
#include <degitx/async/task_scope.hpp>
#include <degitx/async/timeout.hpp>
#include <degitx/core/ascii.hpp>
#include <degitx/core/parse.hpp>
#include <degitx/core/strings.hpp>
#include <degitx/http/client.hpp>
#include <degitx/net/interfaces.hpp>
#include <degitx/net/udp.hpp>
#include <degitx/sys/random.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <format>
#include <span>
#include <utility>

// A reference given to a task here outlives it: it is awaited or joined where the reference came
// from. NOLINTBEGIN(cppcoreguidelines-avoid-reference-coroutine-parameters): see above

namespace librats {

namespace async = degitx::async;
namespace http = degitx::http;
namespace net = degitx::net;
namespace url = degitx::url;

namespace {

using namespace std::chrono_literals;

// The question is asked this many times (datagrams get lost), each time for the answers of two
// seconds: the time (MX) devices are told to spread them over.
constexpr int kSearches = 3;
constexpr auto kSearchTime = 2s;
// A network has a handful of devices that describe themselves; more is somebody's flood.
constexpr std::size_t kMaxDevices = 32;

// A device on the local network that has anything to say says it at once; what is above that is
// for a router busy with its table of ports.
constexpr auto kConnectTimeout = 4s;
constexpr auto kSilence = 4s;
constexpr auto kWholeExchange = 10s;
constexpr std::uint64_t kMaxPage = std::uint64_t{256} * 1024;

// Routers describe themselves as the first or the second; some answer only to the third, as do
// many that are no routers.
constexpr std::array<std::string_view, 3> kSearchTargets{
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    "upnp:rootdevice",
};

constexpr std::array<std::string_view, 3> kWanServices{
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
};

// UPnP errors with an answer to them.
constexpr int kActionFailed = 501; // what some routers say for a conflict
constexpr int kConflict = 718;     // the external port is another host's
constexpr int kOnlyPermanent = 725;

constexpr int kPortsToTry = 6;

std::size_t find_ignoring_case(std::string_view text, std::string_view what, std::size_t from) {
    const std::string_view rest = text.substr((std::min)(from, text.size()));
    const auto found =
        std::ranges::search(rest, what, {}, degitx::ascii_to_lower, degitx::ascii_to_lower);
    if (found.empty() && !what.empty()) {
        return std::string_view::npos;
    }
    return from + static_cast<std::size_t>(found.begin() - rest.begin());
}

// The contents of the first element `tag` at or after `from`, and where it ends.
struct Element {
    std::string_view text;
    std::size_t end = 0;
};
std::optional<Element> find_element(std::string_view xml, std::string_view tag,
                                    std::size_t from = 0) {
    const std::string opening = std::format("<{}", tag);
    const std::string closing = std::format("</{}>", tag);
    for (std::size_t at = find_ignoring_case(xml, opening, from); at != std::string_view::npos;
         at = find_ignoring_case(xml, opening, at + 1)) {
        const std::size_t name_end = at + opening.size();
        if (name_end >= xml.size()) {
            return std::nullopt;
        }
        // <service>, <service a="b">, but not <serviceList>.
        if (xml[name_end] != '>' && !degitx::ascii_is_space(xml[name_end])) {
            continue;
        }
        const std::size_t begin = xml.find('>', name_end);
        if (begin == std::string_view::npos) {
            return std::nullopt;
        }
        const std::size_t end = find_ignoring_case(xml, closing, begin);
        if (end == std::string_view::npos) {
            return std::nullopt;
        }
        return Element{.text = xml.substr(begin + 1, end - begin - 1), .end = end + closing.size()};
    }
    return std::nullopt;
}

// http, and to a numeric address that is not the Internet's.
bool is_local(const url::Url& address) {
    const auto ip = IpAddress::parse(address.hostname());
    return degitx::iequals(address.scheme(), "http") && ip && !ip->is_public() &&
           !ip->is_unspecified();
}

// The interfaces the search goes out on: each network of this host may have the router.
std::vector<std::uint32_t> multicast_networks() {
    std::vector<std::uint32_t> networks;
    const auto interfaces = net::network_interfaces();
    if (!interfaces) {
        return {0}; // the one the system picks
    }
    for (const net::NetworkInterface& nic : *interfaces) {
        const bool has_v4 = std::ranges::any_of(
            nic.addresses, [](const net::InterfaceAddress& address) { return address.ip.is_v4(); });
        if (nic.up && nic.multicast && !nic.loopback && has_v4) {
            networks.push_back(nic.index);
        }
    }
    return networks;
}

std::string search_request(std::string_view target) {
    return std::format("M-SEARCH * HTTP/1.1\r\n"
                       "HOST: {}\r\n"
                       "MAN: \"ssdp:discover\"\r\n"
                       "MX: {}\r\n"
                       "ST: {}\r\n"
                       "\r\n",
                       upnp::kSearchAddress.to_string(), kSearchTime.count(), target);
}

async::Task<Status> ask_for_devices(net::UdpSocket& socket, Address to,
                                    const std::vector<std::uint32_t>& networks) {
    Status sent = Error{Errc::network_unreachable, "UPnP: no network to look for a router on"};
    bool any_sent = false;
    for (const std::uint32_t network : networks) {
        if (to.ip.is_multicast()) {
            if (Status chosen = socket.set_multicast_interface(network); !chosen) {
                sent = std::move(chosen);
                continue;
            }
        }
        for (const std::string_view target : kSearchTargets) {
            const std::string request = search_request(target);
            sent = co_await socket.send_to(std::as_bytes(std::span(request)), to);
            any_sent = any_sent || sent;
        }
    }
    co_return any_sent ? Status{} : std::move(sent);
}

std::string mapping_arguments(const PortMapping& mapping) {
    return std::format("<NewRemoteHost></NewRemoteHost>"
                       "<NewExternalPort>{}</NewExternalPort>"
                       "<NewProtocol>{}</NewProtocol>",
                       mapping.external_port, to_string(mapping.protocol));
}

Error refusal(std::string_view action, int fault) {
    return {Errc::permission_denied, fault < 0 ? std::format("UPnP: {}: HTTP {}", action, -fault)
                                               : std::format("UPnP: {}: error {}", action, fault)};
}

} // namespace

namespace upnp {

std::string_view xml_text(std::string_view xml, std::string_view tag) {
    const auto element = find_element(xml, tag);
    return element ? degitx::trim(element->text) : std::string_view{};
}

std::optional<url::Url> description_url(std::string_view answer) {
    constexpr std::string_view kLocation = "location:";
    for (const std::string_view line : degitx::split(answer, '\n')) {
        if (!degitx::istarts_with(line, kLocation)) {
            continue;
        }
        auto location = url::Url::parse(degitx::trim(line.substr(kLocation.size())));
        if (!location || !is_local(*location)) {
            return std::nullopt;
        }
        return *std::move(location);
    }
    return std::nullopt;
}

Result<WanService> find_wan_service(std::string_view description, const url::Url& from) {
    for (auto service = find_element(description, "service"); service;
         service = find_element(description, "service", service->end)) {
        const std::string_view type = xml_text(service->text, "serviceType");
        const std::string_view control = xml_text(service->text, "controlURL");
        if (control.empty() || std::ranges::none_of(kWanServices, [type](std::string_view wanted) {
                return degitx::iequals(type, wanted);
            })) {
            continue;
        }
        // Against <URLBase>, else where the description came from; and from the root, whatever
        // the path of either, as routers mean it.
        const auto given_base = url::Url::parse(xml_text(description, "URLBase"));
        const url::Url& base = given_base && is_local(*given_base) ? *given_base : from;
        const bool absolute = degitx::istarts_with(control, "http://");
        const std::string reference = absolute || control.starts_with('/')
                                          ? std::string(control)
                                          : std::format("/{}", control);
        DEGITX_TRY_ASSIGN(url::Url resolved, base.resolve(reference));
        if (!is_local(resolved)) {
            return Error{
                Errc::permission_denied,
                std::format("the router's control URL {} is not its own", resolved.text())};
        }
        return WanService{.type = std::string(type), .control = std::move(resolved)};
    }
    return Error{Errc::not_found, "it forwards no ports"};
}

} // namespace upnp

UpnpMapper::UpnpMapper(const Address& search)
    : search_(search), random_(degitx::sys::secure_random_u64()) {}

async::Task<Status> UpnpMapper::find_router(async::ThreadPool& pool) {
    pool_ = &pool;
    async::EventLoop& loop = co_await async::current_loop();
    const std::vector<std::uint32_t> networks =
        search_.ip.is_multicast() ? co_await async::offload(pool, multicast_networks)
                                  : std::vector<std::uint32_t>{0};
    // An answer says which of this host's addresses it was sent to: the one to forward to.
    DEGITX_CO_TRY_ASSIGN(
        net::UdpSocket socket,
        net::UdpSocket::bind(loop, Address{.ip = IpAddress::any(net::IpFamily::v4), .port = 0},
                             {.packet_info = true}));

    // The devices that answer are looked at side by side: a television that takes its time holds
    // up nobody.
    std::optional<Router> found;
    std::vector<std::string> seen;
    Status asked;
    async::TaskScope looking(loop, co_await async::current_stop_token());
    for (int i = 0; i < kSearches && !looking.stop_requested(); ++i) {
        asked = co_await ask_for_devices(socket, search_, networks);
        if (!asked) {
            break;
        }
        const auto until = loop.clock().now() + kSearchTime;
        std::array<std::byte, 2048> buffer; // NOLINT(cppcoreguidelines-pro-type-member-init)
        while (true) {
            const Result<net::Datagram> answer = co_await async::with_deadline(
                socket.receive_from(buffer), until, looking.stop_token());
            if (!answer) {
                break; // the time is up, or a router was found, or this task is cancelled
            }
            const std::string_view text(
                // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): bytes as text
                reinterpret_cast<const char*>(buffer.data()), answer->size);
            auto location = upnp::description_url(text);
            if (!location || seen.size() >= kMaxDevices ||
                std::ranges::find(seen, location->text()) != seen.end()) {
                continue;
            }
            seen.emplace_back(location->text());
            looking.spawn(look_at(*std::move(location), answer->to, looking, found));
        }
    }
    co_await looking.join();

    if (!found) {
        if ((co_await async::current_stop_token()).stop_requested()) {
            co_return Errc::cancelled;
        }
        if (!asked) {
            co_return std::move(asked).error();
        }
        co_return Error{
            Errc::not_found,
            std::format("UPnP: no router among the {} device(s) that answered", seen.size())};
    }
    router_ = *std::move(found);
    DEGITX_LOG_DEBUG(kLogUpnp, "Found a router: {} at {}, this host is {}", router_.service.type,
                     router_.service.control.text(), router_.us.to_string());
    co_return {};
}

async::Task<void> UpnpMapper::look_at(url::Url location, IpAddress us, async::TaskScope& search,
                                      std::optional<Router>& found) {
    http::ClientRequest request;
    request.url = location;
    const Result<Page> page = co_await fetch(std::move(request));
    if (!page || page->status != 200) {
        DEGITX_LOG_DEBUG(kLogUpnp, "No description at {}: {}", location.text(),
                         page ? std::format("HTTP {}", page->status) : page.error().message());
        co_return;
    }
    Result<upnp::WanService> service = upnp::find_wan_service(page->body, location);
    if (!service) {
        DEGITX_LOG_DEBUG(kLogUpnp, "Not a router at {}: {}", location.text(),
                         service.error().message());
        co_return;
    }
    if (!found) {
        found = Router{.service = *std::move(service), .us = us};
        search.request_stop();
    }
}

async::Task<Result<UpnpMapper::Page>> UpnpMapper::fetch(http::ClientRequest request) {
    // A client for one request: what is asked for next comes minutes later, or on a connection
    // that the small servers in routers have closed by then.
    http::ClientOptions options;
    options.limits.max_body_size = kMaxPage;
    options.connect_timeout = kConnectTimeout;
    options.io_timeout = kSilence;
    http::Client client(*pool_, std::move(options));
    request.follow_redirects = false; // the URL was checked, where it leads was not
    DEGITX_CO_TRY(request.headers.add("Connection", "close"));

    const auto exchange = [](http::Client& via,
                             http::ClientRequest what) -> async::Task<Result<Page>> {
        DEGITX_CO_TRY_ASSIGN(http::ResponseStream stream, co_await via.open(std::move(what)));
        Page page;
        page.status = stream.response().status;
        while (true) {
            const Result<std::string_view> piece = co_await stream.read_some();
            if (!piece && (page.body.empty() || piece == Errc::cancelled)) {
                co_return piece.error();
            }
            // An error in the middle: these servers get the length wrong, or keep the connection
            // when they said they would not. What was said is said.
            if (!piece || piece->empty()) {
                co_return page;
            }
            page.body.append(*piece);
        }
    };
    co_return co_await async::with_timeout(exchange(client, std::move(request)), kWholeExchange);
}

async::Task<Result<UpnpMapper::Answer>> UpnpMapper::call(std::string action,
                                                         std::string arguments) {
    const upnp::WanService& service = router_.service;
    http::ClientRequest request;
    request.method = "POST";
    request.url = service.control;
    DEGITX_CO_TRY(request.headers.add("Content-Type", "text/xml; charset=\"utf-8\""));
    DEGITX_CO_TRY(
        request.headers.add("SOAPAction", std::format("\"{}#{}\"", service.type, action)));
    request.body = std::format("<?xml version=\"1.0\"?>\r\n"
                               "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
                               "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
                               "<s:Body><u:{0} xmlns:u=\"{1}\">{2}</u:{0}></s:Body></s:Envelope>",
                               action, service.type, arguments);

    Result<Page> page = co_await fetch(std::move(request));
    if (!page) {
        co_return std::move(page).error().with_context("UPnP: {}", action);
    }
    // An error comes with HTTP 500, from some routers with 200.
    if (const std::string_view code = upnp::xml_text(page->body, "errorCode"); !code.empty()) {
        const int fault = degitx::parse_int<int>(code).value_or(kActionFailed);
        co_return Answer{.body = std::move(page->body), .fault = fault};
    }
    if (page->status != 200) {
        co_return Answer{.body = std::move(page->body), .fault = -page->status};
    }
    co_return Answer{.body = std::move(page->body), .fault = 0};
}

async::Task<Result<IpAddress>> UpnpMapper::external_ip() {
    DEGITX_CO_TRY_ASSIGN(const Answer answer, co_await call("GetExternalIPAddress", ""));
    if (answer.fault != 0) {
        co_return refusal("GetExternalIPAddress", answer.fault);
    }
    auto ip = IpAddress::parse(upnp::xml_text(answer.body, "NewExternalIPAddress"));
    if (!ip || ip->is_unspecified()) {
        co_return Error{Errc::not_found, "UPnP: the router has no address outside"};
    }
    co_return *ip;
}

async::Task<Result<std::chrono::seconds>> UpnpMapper::open(PortMapping& mapping,
                                                           std::chrono::seconds lease) {
    int fault = 0;
    for (int i = 0; i < kPortsToTry; ++i) {
        if (router_.permanent_only) {
            lease = std::chrono::seconds::zero();
        }
        if (mapping.state == PortMapping::State::Closed) {
            mapping.state = PortMapping::State::Asked;
        }
        DEGITX_CO_TRY_ASSIGN(
            const Answer answer,
            co_await call("AddPortMapping",
                          std::format("{}<NewInternalPort>{}</NewInternalPort>"
                                      "<NewInternalClient>{}</NewInternalClient>"
                                      "<NewEnabled>1</NewEnabled>"
                                      "<NewPortMappingDescription>rats</NewPortMappingDescription>"
                                      "<NewLeaseDuration>{}</NewLeaseDuration>",
                                      mapping_arguments(mapping), mapping.internal_port,
                                      router_.us.to_string(), lease.count())));
        if (answer.fault == 0) {
            mapping.state = PortMapping::State::Open;
            co_return lease;
        }
        mapping.state = PortMapping::State::Closed;
        fault = answer.fault;
        if (fault == kOnlyPermanent && !router_.permanent_only) {
            router_.permanent_only = true;
        } else if (fault == kConflict || fault == kActionFailed) {
            const auto port = degitx::uniform_int<std::uint16_t>(random_, 49152, 65535);
            DEGITX_LOG_DEBUG(kLogUpnp, "The router's port {} is taken (error {}); trying {}",
                             mapping.external_port, fault, port);
            mapping.external_port = port;
        } else {
            break;
        }
    }
    co_return refusal("AddPortMapping", fault);
}

async::Task<Result<bool>> UpnpMapper::is_ours(PortMapping mapping) {
    DEGITX_CO_TRY_ASSIGN(const Answer answer,
                         co_await call("GetSpecificPortMappingEntry", mapping_arguments(mapping)));
    co_return answer.fault == 0 &&
        IpAddress::parse(upnp::xml_text(answer.body, "NewInternalClient")) ==
            router_.us&& degitx::parse_int<std::uint16_t>(
                upnp::xml_text(answer.body, "NewInternalPort")) == mapping.internal_port;
}

async::Task<Status> UpnpMapper::close(PortMapping mapping) {
    // A router closes any port for anyone: one that we only asked for may be another host's.
    if (mapping.state == PortMapping::State::Asked) {
        DEGITX_CO_TRY_ASSIGN(const bool ours, co_await is_ours(mapping));
        if (!ours) {
            co_return {};
        }
    }
    DEGITX_CO_TRY_ASSIGN(const Answer answer,
                         co_await call("DeletePortMapping", mapping_arguments(mapping)));
    co_return answer.fault == 0 ? Status{} : Status{refusal("DeletePortMapping", answer.fault)};
}

} // namespace librats

// NOLINTEND(cppcoreguidelines-avoid-reference-coroutine-parameters)
