#pragma once

// A home router for tests, on the loopback: it answers an SSDP search, serves its description and
// its SOAP calls over HTTP, and speaks NAT-PMP. It keeps the table of ports it was asked for.
//
//   FakeRouter router(loop);
//   router.run(scope);                       // until the scope is cancelled
//   UpnpMapper mapper(router.search_address());
//
// Its tasks run on `loop`; the knobs are set before run(), the rest may be read from any thread.

#include "librats/core/address.h"
#include "librats/core/bytes.h"
#include "librats/nat/port_mapping.h"
#include "librats/nat/upnp.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/sleep.hpp>
#include <degitx/async/task.hpp>
#include <degitx/async/task_scope.hpp>
#include <degitx/core/parse.hpp>
#include <degitx/core/scope_exit.hpp>
#include <degitx/http/server.hpp>
#include <degitx/net/tcp.hpp>
#include <degitx/net/udp.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <format>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace librats::test {

class FakeRouter {
    using Address = librats::Address;

public:
    struct Entry {
        std::string client;
        std::uint16_t port = 0;
        std::uint32_t lease = 0;
        friend bool operator==(const Entry&, const Entry&) = default;
    };
    struct Key {
        std::string protocol;
        std::uint16_t external_port = 0;
        friend auto operator<=>(const Key&, const Key&) = default;
    };
    using Datagram = std::vector<std::uint8_t>;

    explicit FakeRouter(degitx::async::EventLoop& loop)
        : search_(bind(loop)),
          natpmp_(bind(loop)),
          listener_(degitx::net::TcpListener::listen(loop, loopback()).value()),
          server_([this](degitx::http::Exchange& exchange) { return serve(exchange); },
                  {.drain_timeout = std::chrono::milliseconds{0}}) {}

    [[nodiscard]] Address search_address() const { return search_.local_address().value(); }
    [[nodiscard]] Address natpmp_address() const { return natpmp_.local_address().value(); }
    [[nodiscard]] std::string description_url() const {
        return std::format("http://{}/desc/root.xml",
                           listener_.local_address().value().to_string());
    }

    void run(degitx::async::TaskScope& scope) {
        scope.spawn(answer_searches());
        scope.spawn(answer_natpmp());
        scope.spawn(serve_http());
    }
    template <class Tasks>
    void run_on(Tasks& tasks) { // the same, from another thread
        tasks.spawn(answer_searches());
        tasks.spawn(answer_natpmp());
        tasks.spawn(serve_http());
    }

    // --- Knobs ---
    std::string service = "urn:schemas-upnp-org:service:WANIPConnection:1";
    std::string external_ip = "8.8.4.4";
    bool permanent_only = false;
    // The URL given to a search, when not the description's; nothing is given for "".
    std::optional<std::string> location;
    // Waited for before the answer to this action, after it was carried out.
    std::string slow_action;
    std::chrono::milliseconds slow_time{std::chrono::hours{1}};
    // The reply to a NAT-PMP request, when not what a router says.
    std::function<std::optional<Datagram>(const Datagram& request)> natpmp_reply;
    // Called on the loop for each search request.
    std::function<void()> on_search;
    std::atomic<bool> dead{false}; // answers nothing at all

    // --- What it was asked ---
    [[nodiscard]] std::map<Key, Entry> table() const {
        const std::lock_guard lock(mutex_);
        return table_;
    }
    void set(const Key& key, const Entry& entry) {
        const std::lock_guard lock(mutex_);
        table_[key] = entry;
    }
    [[nodiscard]] std::vector<std::string> actions() const {
        const std::lock_guard lock(mutex_);
        return actions_;
    }
    [[nodiscard]] std::vector<Datagram> natpmp_requests() const {
        const std::lock_guard lock(mutex_);
        return natpmp_requests_;
    }

private:
    static Address loopback() { return {IpAddress::v4(127, 0, 0, 1), 0}; }
    static degitx::net::UdpSocket bind(degitx::async::EventLoop& loop) {
        return degitx::net::UdpSocket::bind(loop, loopback()).value();
    }

    degitx::async::Task<void> answer_searches() {
        std::array<std::byte, 2048> buffer{};
        while (true) {
            const auto question = co_await search_.receive_from(buffer);
            if (!question) {
                co_return;
            }
            if (on_search) {
                on_search();
            }
            const std::string url = location.value_or(description_url());
            if (dead || url.empty()) {
                continue;
            }
            const std::string answer =
                std::format("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\n"
                            "Location: {}\r\nST: upnp:rootdevice\r\n\r\n",
                            url);
            static_cast<void>(
                co_await search_.send_to(std::as_bytes(std::span(answer)), question->from));
        }
    }

    degitx::async::Task<void> answer_natpmp() {
        std::array<std::byte, 64> buffer{};
        while (true) {
            const auto asked = co_await natpmp_.receive_from(buffer);
            if (!asked) {
                co_return;
            }
            const ByteView bytes = to_uint8(std::as_bytes(std::span(buffer)).first(asked->size));
            const Datagram request(bytes.begin(), bytes.end());
            {
                const std::lock_guard lock(mutex_);
                natpmp_requests_.push_back(request);
            }
            if (dead || request.size() < 2) {
                continue;
            }
            const auto reply = natpmp_reply ? natpmp_reply(request) : natpmp_answer(request);
            if (reply) {
                static_cast<void>(
                    co_await natpmp_.send_to(std::as_bytes(std::span(*reply)), asked->from));
            }
        }
    }

public:
    // [version][op | 0x80][result:u16][epoch:u32], then the address, or the ports and the lease.
    [[nodiscard]] static Datagram natpmp_answer(const Datagram& request) {
        Datagram reply{0, static_cast<std::uint8_t>(request[1] | 0x80), 0, 0, 0, 0, 0, 9};
        if (request[1] == 0) {
            reply.insert(reply.end(), {8, 8, 4, 4});
        } else {
            reply.insert(reply.end(), {request[4], request[5], 0xC3, 0x51, 0, 0, 0x0E, 0x10});
        }
        return reply;
    }

private:
    degitx::async::Task<void> serve_http() { static_cast<void>(co_await server_.run(listener_)); }

    // NOLINTNEXTLINE(cppcoreguidelines-avoid-reference-coroutine-parameters): the server awaits it
    degitx::async::Task<Status> serve(degitx::http::Exchange& exchange) {
        while (dead) {
            DEGITX_CO_TRY(co_await degitx::async::sleep_for(std::chrono::hours{1}));
        }
        if (exchange.request().method == "GET") {
            co_return co_await exchange.respond({}, description());
        }
        DEGITX_CO_TRY_ASSIGN(const std::string body, co_await exchange.read_body(64 * 1024));
        const std::string header(exchange.request().headers.get("SOAPAction").value_or(""));
        const std::string prefix = std::format("\"{}#", service);
        if (exchange.request().target != "/ctl/IPConn" || !header.starts_with(prefix)) {
            co_return co_await exchange.respond({.status = 404}, "");
        }
        const std::string action = header.substr(prefix.size(), header.size() - prefix.size() - 1);
        // Not a structured binding: GCC takes one that lives in a coroutine for uninitialized.
        const auto reply = act(action, body);
        if (action == slow_action) {
            DEGITX_CO_TRY(co_await degitx::async::sleep_for(slow_time));
        }
        if (reply.first != 0) {
            co_return co_await exchange.respond(
                {.status = 500}, std::format("<s:Fault><detail><UPnPError><errorCode>{}</errorCode>"
                                             "</UPnPError></detail></s:Fault>",
                                             reply.first));
        }
        co_return co_await exchange.respond(
            {}, std::format("<s:Body><u:{0}Response>{1}</u:{0}Response></s:Body>", action,
                            reply.second));
    }

    [[nodiscard]] std::string description() const {
        return std::format(
            "<?xml version=\"1.0\"?>\n<root><device><serviceList>"
            "<service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>"
            "<controlURL>/ctl/L3F</controlURL></service>"
            "<service>\n <serviceType>{}</serviceType>\n <controlURL>ctl/IPConn</controlURL>\n"
            "</service></serviceList></device></root>",
            service);
    }

    std::pair<int, std::string> act(const std::string& action, std::string_view body) {
        const auto argument = [body](std::string_view name) {
            return std::string(upnp::xml_text(body, name));
        };
        const auto number = [&argument]<class T>(std::string_view name, T /*type*/) {
            return degitx::parse_int<T>(argument(name)).value_or(T{0});
        };
        const std::lock_guard lock(mutex_);
        actions_.push_back(action);
        if (action == "GetExternalIPAddress") {
            return {0, std::format("<NewExternalIPAddress>{}</NewExternalIPAddress>", external_ip)};
        }
        const Key key{argument("NewProtocol"), number("NewExternalPort", std::uint16_t{})};
        const auto found = table_.find(key);
        if (action == "AddPortMapping") {
            const Entry entry{argument("NewInternalClient"),
                              number("NewInternalPort", std::uint16_t{}),
                              number("NewLeaseDuration", std::uint32_t{})};
            if (permanent_only && entry.lease != 0) {
                return {725, ""};
            }
            if (found != table_.end() && found->second.client != entry.client) {
                return {718, ""};
            }
            table_[key] = entry;
            return {0, ""};
        }
        if (found == table_.end()) {
            return {714, ""};
        }
        if (action == "GetSpecificPortMappingEntry") {
            return {0, std::format("<NewInternalPort>{}</NewInternalPort>"
                                   "<NewInternalClient>{}</NewInternalClient>",
                                   found->second.port, found->second.client)};
        }
        table_.erase(found); // DeletePortMapping
        return {0, ""};
    }

    degitx::net::UdpSocket search_;
    degitx::net::UdpSocket natpmp_;
    degitx::net::TcpListener listener_;
    degitx::http::Server server_;

    mutable std::mutex mutex_;
    std::map<Key, Entry> table_;
    std::vector<std::string> actions_;
    std::vector<Datagram> natpmp_requests_;
};

} // namespace librats::test
