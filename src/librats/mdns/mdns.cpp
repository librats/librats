#include "librats/mdns/mdns.h"

#include "librats/core/log.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/offload.hpp>
#include <degitx/async/sleep.hpp>
#include <degitx/async/task_scope.hpp>
#include <degitx/async/timeout.hpp>
#include <degitx/sys/random.hpp>

#include <algorithm>
#include <cstddef>
#include <format>
#include <optional>
#include <span>
#include <utility>
#include <variant>

// A reference given to a task here outlives it: it is awaited or joined where the reference came
// from. NOLINTBEGIN(cppcoreguidelines-avoid-reference-coroutine-parameters): see above

namespace librats {

namespace async = degitx::async;
namespace net = degitx::net;

namespace {

using namespace std::chrono_literals;

constexpr std::uint16_t kPort = 5353;
constexpr IpAddress kGroupV4 = IpAddress::v4(224, 0, 0, 251);
constexpr IpAddress kGroupV6 =
    IpAddress::v6({0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFB});

constexpr int kHops = 255; // what RFC 6762 asks for

// A question is repeated after this long, and then after twice as long each time: datagrams get
// lost, above all where the network has only just come up.
constexpr auto kFirstPause = 1s;
// Answers are spread over a random wait, so that those of several hosts do not collide.
constexpr auto kAnswerSoonest = 20ms;
constexpr auto kAnswerLatest = 120ms;
// However often it is asked for, the same is said once in this time (RFC 6762, section 6).
constexpr auto kQuiet = 1s;
// Our own question comes back to us within this time, and is not somebody else's.
constexpr auto kEcho = 500ms;

// For each interface; what one has above that are temporary addresses.
constexpr std::size_t kMaxAddresses = 8;
// After so many datagrams in a row the loop has its turn.
constexpr int kMaxInARow = 32;

// NOLINTNEXTLINE(cppcoreguidelines-avoid-reference-coroutine-parameters): awaited at once
async::Task<Status> wait_for(async::Event& event) {
    co_return co_await event.wait();
}

// A name as one DNS label: spaces, dots and anything beyond ASCII become '-'.
std::string to_label(std::string_view name) {
    std::string label(name.substr(0, dns::kMaxLabelSize));
    for (char& c : label) {
        const bool kept =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!kept) {
            c = '-';
        }
    }
    return label;
}

// The data of the first record in `message` of type T that is called `name`, or nullptr.
template <class T>
const T* find_record(const dns::Message& message, std::string_view name) {
    for (const auto* section : {&message.answers, &message.additionals}) {
        for (const dns::Record& record : *section) {
            const T* data = std::get_if<T>(&record.data);
            if (data != nullptr && dns::same_name(record.name, name)) {
                return data;
            }
        }
    }
    return nullptr;
}

IpAddress address_of(const dns::Message& message, std::string_view host, const IpAddress& sender) {
    const IpAddress named = without_zone(sender);
    std::optional<IpAddress> first;
    for (const auto* section : {&message.answers, &message.additionals}) {
        for (const dns::Record& record : *section) {
            const auto* ip = std::get_if<IpAddress>(&record.data);
            if (ip == nullptr || !dns::same_name(record.name, host)) {
                continue;
            }
            if (*ip == named) {
                return sender;
            }
            // Which interface a link-local IPv6 address is on, only the sender's own tells. A
            // loopback one is of use only from this host; Linux without a network sends from
            // 0.0.0.0 there.
            const bool usable = !ip->is_unspecified() && !ip->is_multicast() &&
                                (!ip->is_loopback() || sender.is_unspecified()) &&
                                !(ip->is_v6() && ip->is_link_local());
            if (usable && !first) {
                first = *ip;
            }
        }
    }
    return first.value_or(sender);
}

bool has_family(const net::NetworkInterface& nic, IpFamily family) {
    return std::ranges::any_of(nic.addresses, [family](const net::InterfaceAddress& address) {
        return address.ip.family() == family;
    });
}

// The ones to speak on: every one that leads to a network, and without any, as on a machine that
// is offline, the loopback one, for the other nodes on this host.
std::vector<net::NetworkInterface> usable(const std::vector<net::NetworkInterface>& interfaces) {
    std::vector<net::NetworkInterface> networks;
    std::vector<net::NetworkInterface> loopback;
    for (const net::NetworkInterface& nic : interfaces) {
        if (!nic.up || nic.index == 0 || nic.addresses.empty()) {
            continue;
        }
        if (nic.loopback) {
            loopback.push_back(nic);
        } else if (nic.multicast) {
            networks.push_back(nic);
        }
    }
    return networks.empty() ? loopback : networks;
}

} // namespace

std::vector<MdnsService> find_services(const dns::Message& message, std::string_view service_type,
                                       const IpAddress& sender) {
    std::vector<MdnsService> services;
    for (const auto* section : {&message.answers, &message.additionals}) {
        for (const dns::Record& record : *section) {
            const auto* ptr = std::get_if<dns::Ptr>(&record.data);
            if (ptr == nullptr || record.ttl == 0 || !dns::same_name(record.name, service_type)) {
                continue;
            }
            const auto* srv = find_record<dns::Srv>(message, ptr->instance);
            if (srv == nullptr) {
                continue;
            }
            const Address address{.ip = address_of(message, srv->host, sender), .port = srv->port};
            if (ptr->instance.empty() || !is_dialable(address)) {
                continue;
            }
            const auto* txt = find_record<dns::Txt>(message, ptr->instance);
            services.push_back({.service_name = ptr->instance,
                                .host_name = srv->host,
                                .address = address,
                                .txt_records = txt != nullptr ? *txt : dns::Txt{}});
        }
    }
    return services;
}

MdnsClient::MdnsClient(MdnsConfig config, OnService on_service, Interfaces interfaces)
    : config_(std::move(config)),
      on_service_(std::move(on_service)),
      interfaces_(std::move(interfaces)),
      random_(degitx::sys::secure_random_u64()) {
    if (config_.port != 0) {
        std::string label = to_label(config_.instance_name);
        if (label.empty()) {
            label = "librats-node";
        }
        own_name_ = label + "." + config_.service_type;
        // A host name of its own and not the computer's: that one is the system's to announce,
        // with addresses we may not know of.
        own_host_ = label + ".local";
    }
}

Status MdnsClient::open(async::EventLoop& loop) {
    dns::Message question;
    question.questions = {{.name = config_.service_type, .type = dns::RecordType::Ptr}};
    DEGITX_TRY_ASSIGN(question_, dns::encode(question));
    DEGITX_TRY(announcement({})); // what the records may hold does not change with the addresses

    loop_ = &loop;
    std::optional<Error> failure;
    for (const IpFamily family : {IpFamily::v4, IpFamily::v6}) {
        auto socket =
            net::UdpSocket::bind(loop, Address{.ip = IpAddress::any(family), .port = kPort},
                                 {.share_port = true, .packet_info = true});
        Status ready = socket ? socket->set_multicast_hops(kHops) : Status{socket.error()};
        if (!ready) {
            DEGITX_LOG_DEBUG(kLogMdns, "{}", ready.error().message());
            if (!failure) {
                failure = std::move(ready).error();
            }
            continue;
        }
        channels_.push_back(
            {.group = family == IpFamily::v4 ? kGroupV4 : kGroupV6, .socket = *std::move(socket)});
    }
    if (channels_.empty() && failure) {
        return *std::move(failure);
    }
    return {};
}

void MdnsClient::network_changed() noexcept {
    networks_changed_ = true;
    wake_.set();
}

async::Task<void> MdnsClient::run(async::ThreadPool& pool) {
    async::TaskScope receiving(*loop_, co_await async::current_stop_token());
    for (Channel& channel : channels_) {
        receiving.spawn(receive(channel));
    }
    networks_changed_ = true;
    Status waited;
    while (waited != Errc::cancelled) {
        wake_.reset();
        if (std::exchange(networks_changed_, false)) {
            if (const auto interfaces = co_await async::offload(pool, interfaces_)) {
                use_networks(*interfaces);
            } else {
                DEGITX_LOG_WARN(kLogMdns, "The networks stay as they were: {}",
                                interfaces.error().message());
            }
        }
        waited = co_await async::with_deadline(wait_for(wake_), send_due());
    }
    co_await receiving.join();
    networks_.clear();
    channels_.clear();
}

// ---- speaking ----

Result<Bytes> MdnsClient::announcement(const std::vector<net::InterfaceAddress>& addresses) const {
    if (own_name_.empty()) {
        return Bytes{};
    }
    dns::Message message;
    message.response = true;
    message.answers = {
        {.name = config_.service_type, .data = dns::Ptr{own_name_}},
        {.name = own_name_, .data = dns::Srv{.host = own_host_, .port = config_.port}},
        {.name = own_name_, .data = config_.txt},
    };
    for (const net::InterfaceAddress& address : addresses) {
        if (message.additionals.size() == kMaxAddresses) {
            break;
        }
        message.additionals.push_back({.name = own_host_, .data = without_zone(address.ip)});
    }
    auto bytes = dns::encode(message);
    if (!bytes) {
        return std::move(bytes).error().with_context("announcing '{}'", own_name_);
    }
    return bytes;
}

void MdnsClient::use_networks(const std::vector<net::NetworkInterface>& interfaces) {
    // All of them anew: whether the system has kept a membership while its interface was gone,
    // nobody says.
    for (const Network& network : networks_) {
        static_cast<void>(network.channel->socket.leave_group(network.channel->group,
                                                              network.interface_index)); // gone
    }
    networks_.clear();

    const Clock::TimePoint now = loop_->clock().now();
    std::string names;
    for (const net::NetworkInterface& nic : usable(interfaces)) {
        bool joined = false;
        for (Channel& channel : channels_) {
            if (!has_family(nic, channel.group.family())) {
                continue;
            }
            if (const Status in = channel.socket.join_group(channel.group, nic.index); !in) {
                DEGITX_LOG_DEBUG(kLogMdns, "Not on '{}': {}", nic.name, in.error().message());
                continue;
            }
            Network& network = networks_.emplace_back();
            network.channel = &channel;
            network.interface_index = nic.index;
            // open() has seen that it can be written.
            network.announcement = announcement(nic.addresses).value_or(Bytes{});
            network.announce_at = now;
            network.ask_at = now;
            network.ask_pause = kFirstPause;
            joined = true;
        }
        if (joined) {
            names += (names.empty() ? "" : ", ") + nic.name;
        }
    }
    DEGITX_LOG_INFO(kLogMdns, "{} on {}",
                    own_name_.empty() ? "Looking for others"
                                      : std::format("Announcing '{}'", own_name_),
                    names.empty() ? "no network yet" : names);
}

MdnsClient::Clock::TimePoint MdnsClient::send_due() {
    const Clock::TimePoint now = loop_->clock().now();
    Clock::TimePoint next = now + 1h; // on no network there is nothing to come back for
    for (Network& network : networks_) {
        if (!network.announcement.empty()) {
            if (network.announce_at <= now) {
                send(network, network.announcement);
                network.announced_at = now;
                network.announce_at = now + config_.announce_every;
            }
            next = (std::min)(next, network.announce_at);
        }
        if (network.ask_at <= now) {
            send(network, question_);
            network.asked_at = now;
            network.ask_at = now + network.ask_pause;
            network.ask_pause =
                (std::min)(network.ask_pause * 2, Clock::Duration{config_.ask_every});
        }
        next = (std::min)(next, network.ask_at);
    }
    return next;
}

void MdnsClient::send(Network& network, const Bytes& message) {
    // Neither of them waits, so that the interface is still the one chosen. A datagram the system
    // has no room for is one that got lost.
    const Address group{.ip = network.channel->group, .port = kPort};
    net::UdpSocket& socket = network.channel->socket;
    Status sent = socket.set_multicast_interface(network.interface_index);
    if (sent) {
        if (const auto result = socket.try_send_to(std::as_bytes(std::span(message)), group);
            !result) {
            sent = result.error();
        }
    }
    if (!sent && !network.silent) { // once, and not twice a minute
        DEGITX_LOG_WARN(kLogMdns, "Nothing goes out to {} on interface {}: {}",
                        network.channel->group.to_string(), network.interface_index,
                        sent.error().message());
    }
    network.silent = !sent;
}

// ---- listening ----

async::Task<void> MdnsClient::receive(Channel& channel) {
    const async::StopToken stopped = co_await async::current_stop_token();
    std::vector<std::byte> buffer(dns::kMaxMessageSize);
    for (int received = 1; !stopped.stop_requested(); ++received) {
        const auto datagram = co_await channel.socket.receive_from(buffer);
        if (!datagram) {
            if (datagram != Errc::cancelled) {
                DEGITX_LOG_DEBUG(kLogMdns, "Receiving failed: {}", datagram.error().message());
                static_cast<void>(co_await async::sleep_for(1s)); // it may fail every time
            }
            continue;
        }
        // What was sent to the group comes from this network: no router passes it on. To this host
        // itself anybody could have sent it.
        if (datagram->to.is_multicast()) {
            handle(to_uint8(std::as_bytes(std::span(buffer)).first(datagram->size)), *datagram,
                   channel);
        }
        if (received % kMaxInARow == 0) {
            co_await async::yield();
        }
    }
}

void MdnsClient::handle(ByteView packet, const net::Datagram& datagram, const Channel& channel) {
    const IpAddress& sender = datagram.from.ip;
    const auto message = dns::decode(packet);
    if (!message) {
        DEGITX_LOG_DEBUG(kLogMdns, "Ignoring {} bytes from {}: {}", packet.size(),
                         sender.to_string(), message.error().message());
        return;
    }
    if (message->response) {
        // Others on this host send from the same address as we do: our own announcement is
        // recognized by its name.
        for (const MdnsService& service : find_services(*message, config_.service_type, sender)) {
            if (!dns::same_name(service.service_name, own_name_)) {
                on_service_(service);
            }
        }
        return;
    }
    for (Network& network : networks_) {
        if (network.channel == &channel && network.interface_index == datagram.interface_index) {
            on_question(*message, network);
        }
    }
}

void MdnsClient::on_question(const dns::Message& query, Network& network) {
    bool for_all = false;
    bool for_us = false;
    for (const dns::Question& question : query.questions) {
        const bool browsing =
            question.type == dns::RecordType::Ptr || question.type == dns::RecordType::Any;
        for_all = for_all || (browsing && dns::same_name(question.name, config_.service_type));
        for_us = for_us || dns::same_name(question.name, own_name_) ||
                 dns::same_name(question.name, own_host_);
    }
    const Clock::TimePoint now = loop_->clock().now();
    // Our own question is answered as anybody's: the others hear of us at the same time.
    if (for_all || for_us) {
        const std::chrono::milliseconds wait(
            degitx::uniform_int(random_, kAnswerSoonest.count(), kAnswerLatest.count()));
        const Clock::TimePoint at = (std::max)(now + wait, network.announced_at + kQuiet);
        if (at < network.announce_at) {
            network.announce_at = at;
            wake_.set();
        }
    }
    // Another's question brings us the answers too. It is not ours to ask for a while; a random
    // while, or all who heard it would ask again at the same time. One that says which answers it
    // has already does not bring them all.
    if (for_all && query.answers.empty() && now - network.asked_at > kEcho) {
        const Clock::Duration ask_every(config_.ask_every);
        network.ask_at = now + ask_every +
                         Clock::Duration(degitx::uniform_int(random_, Clock::Duration::rep{0},
                                                             ask_every.count() / 4));
        network.ask_pause = ask_every;
    }
}

} // namespace librats

// NOLINTEND(cppcoreguidelines-avoid-reference-coroutine-parameters)
