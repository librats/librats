#pragma once

// Finding other librats nodes on the local network: DNS-based service discovery (RFC 6763) over
// multicast DNS (RFC 6762).
//
//   MdnsClient client({.instance_name = "rats-abc123", .port = 4001},
//                     [](const MdnsService& service) { ... });
//   DEGITX_TRY(client.open(loop));                  // on the loop's thread, as everything here
//   scope.spawn(client.run(pool));                  // until the scope is cancelled
//
// It speaks on every network of the host at once, IPv4 and IPv6. On each it asks who is there
// when it begins, a few times within the first half minute, and then once in a while; a question
// that somebody else has just asked is not asked again, as the answers go to everybody. Whoever
// asks is answered, and where nobody does, the service is announced every minute.

#include "librats/core/address.h"
#include "librats/core/bytes.h"
#include "librats/core/result.h"
#include "librats/mdns/dns_message.h"
#include "librats/util/rats_export.h"

#include <degitx/async/clock.hpp>
#include <degitx/async/sync.hpp>
#include <degitx/async/task.hpp>
#include <degitx/core/random.hpp>
#include <degitx/net/interfaces.hpp>
#include <degitx/net/udp.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace degitx::async {
class EventLoop;
class ThreadPool;
} // namespace degitx::async

namespace librats {

// One running instance of a service, as it announced itself.
struct MdnsService {
    std::string service_name; // "rats-abc123._librats._tcp.local"
    std::string host_name;    // "rats-abc123.local"
    Address address;
    std::map<std::string, std::string> txt_records;
};

// The instances of `service_type` that `message`, sent from `sender`, says enough about to reach:
// a name, a port and an address. The address is the sender's if the records name it, or name
// none; else the first one they do.
[[nodiscard]] RATS_API std::vector<MdnsService>
find_services(const dns::Message& message, std::string_view service_type, const IpAddress& sender);

struct MdnsConfig {
    std::string service_type = "_librats._tcp.local";

    // The service to announce: its name, which must be the only one of its kind on the network,
    // and its port; with port 0 there is none, and the client only looks for others. Characters a
    // name cannot have become '-', and it is cut to 63.
    std::string instance_name;
    std::uint16_t port = 0;
    std::map<std::string, std::string> txt;

    std::chrono::seconds announce_every{60};
    std::chrono::seconds ask_every{30};
};

class RATS_API MdnsClient {
public:
    // Called for every announcement heard but our own, so again and again for one service, and
    // once for each network and IP family it is heard on.
    using OnService = std::function<void(const MdnsService& service)>;
    using Interfaces = std::function<Result<std::vector<degitx::net::NetworkInterface>>()>;

    // `interfaces` lists the networks to speak on.
    MdnsClient(MdnsConfig config, OnService on_service,
               Interfaces interfaces = degitx::net::network_interfaces);

    // Takes UDP port 5353, which it shares with the system's own mDNS service. An error if neither
    // IPv4 nor IPv6 has it, and Errc::invalid_argument for TXT records DNS cannot carry. Being on
    // no network is none: there may be one later.
    [[nodiscard]] Status open(degitx::async::EventLoop& loop);

    // After open(). Gives the port back when cancelled. `pool`: for listing the interfaces.
    [[nodiscard]] degitx::async::Task<void> run(degitx::async::ThreadPool& pool);

    // The host's networks or its addresses are others now: begins anew on those there are.
    void network_changed() noexcept;

private:
    using Clock = degitx::async::Clock;

    // One IP family: its socket, on every interface.
    struct Channel {
        IpAddress group;
        degitx::net::UdpSocket socket;
    };
    // One IP family on one interface.
    struct Network {
        Channel* channel = nullptr;
        std::uint32_t interface_index = 0;
        Bytes announcement;  // empty: there is nothing to announce
        bool silent = false; // the last message did not go out

        Clock::TimePoint announce_at;
        Clock::TimePoint announced_at;
        Clock::TimePoint ask_at;
        Clock::TimePoint asked_at;
        Clock::Duration ask_pause{}; // after the next question
    };

    [[nodiscard]] Result<Bytes>
    announcement(const std::vector<degitx::net::InterfaceAddress>& addresses) const;
    void use_networks(const std::vector<degitx::net::NetworkInterface>& interfaces);
    // Sends what is due, and says when to come back.
    [[nodiscard]] Clock::TimePoint send_due();
    static void send(Network& network, const Bytes& message);

    [[nodiscard]] degitx::async::Task<void> receive(Channel& channel);
    void handle(ByteView packet, const degitx::net::Datagram& datagram, const Channel& channel);
    void on_question(const dns::Message& query, Network& network);

    MdnsConfig config_;
    OnService on_service_;
    Interfaces interfaces_;
    std::string own_name_; // of the announced service; empty if there is none
    std::string own_host_;
    Bytes question_;

    degitx::async::EventLoop* loop_ = nullptr;
    std::vector<Channel> channels_;
    std::vector<Network> networks_;
    bool networks_changed_ = false;
    degitx::async::Event wake_; // something is due sooner, or the networks changed
    degitx::Xoshiro256PlusPlus random_;
};

} // namespace librats
