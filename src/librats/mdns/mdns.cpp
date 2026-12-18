#include "librats/mdns/mdns.h"

#include "librats/core/log.h"
#include "librats/core/network.h"

#include <degitx/sys/process.hpp>
#include <degitx/sys/random.hpp>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <exception>
#include <iterator>
#include <type_traits>
#include <utility>
#include <variant>

namespace librats {

namespace {

constexpr std::string_view kDefaultServiceType = "_librats._tcp.local";
constexpr Address kMulticastGroup{.ip = IpAddress::v4(224, 0, 0, 251), .port = 5353};

constexpr std::size_t kMaxServices = 1024;
constexpr std::chrono::minutes kForgetAfter{10};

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

// The IPv4 address others on the network can use, if there is one: rather not a link-local one
// (169.254.x.x), which an interface gives itself when nobody else does.
std::optional<IpAddress> find_local_ip() {
    std::optional<IpAddress> link_local;
    for (const IpAddress& address : local_addresses()) {
        if (!address.is_v4() || address.is_loopback()) {
            continue;
        }
        if (!address.is_link_local()) {
            return address;
        }
        if (!link_local) {
            link_local = address;
        }
    }
    return link_local;
}

in_addr to_in_addr(const IpAddress& address) {
    in_addr out{};
    std::memcpy(&out, address.bytes().data(), sizeof(out));
    return out;
}

template <class T>
bool set_option(socket_t socket, int level, int option, const T& value) {
    return setsockopt(socket, level, option, reinterpret_cast<const char*>(&value),
                      sizeof(value)) == 0;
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
    std::optional<IpAddress> first;
    for (const auto* section : {&message.answers, &message.additionals}) {
        for (const dns::Record& record : *section) {
            const auto* ip = std::get_if<IpAddress>(&record.data);
            if (ip == nullptr || !dns::same_name(record.name, host)) {
                continue;
            }
            if (*ip == sender) {
                return sender;
            }
            const bool usable = !ip->is_unspecified() && !ip->is_loopback() && !ip->is_multicast();
            if (usable && !first) {
                first = *ip;
            }
        }
    }
    return first.value_or(sender);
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
                                .txt_records = txt != nullptr ? *txt : dns::Txt{},
                                .last_seen = std::chrono::steady_clock::now()});
        }
    }
    return services;
}

MdnsClient::MdnsClient()
    : service_type_(kDefaultServiceType),
      local_ip_(find_local_ip()),
      rng_(degitx::sys::secure_random_u64()) {
    const std::string host = to_label(degitx::sys::host_name().value_or(""));
    host_name_ = (host.empty() ? "unknown-host" : host) + ".local";
}

MdnsClient::~MdnsClient() {
    stop();
}

void MdnsClient::set_service_callback(MdnsServiceCallback callback) {
    service_callback_ = std::move(callback);
}

void MdnsClient::set_service_type(const std::string& service_type) {
    service_type_ = service_type;
}

void MdnsClient::set_announcement_interval(std::chrono::seconds interval) {
    announcement_interval_ = interval;
}

void MdnsClient::set_query_interval(std::chrono::seconds interval) {
    query_interval_ = interval;
}

// ---- lifecycle ----

Status MdnsClient::start() {
    if (running_.load()) {
        return {};
    }
    if (!init_socket_library()) {
        return last_socket_error().with_context("mDNS: initializing the socket library");
    }
    if (Status created = create_multicast_socket(); !created) {
        return std::move(created).error().with_context("mDNS");
    }
    if (Status joined = join_multicast_group(); !joined) {
        close_multicast_socket();
        return std::move(joined).error().with_context("mDNS");
    }
    running_.store(true);
    receiver_thread_ = std::thread(&MdnsClient::receiver_loop, this);
    DEGITX_LOG_INFO(kLogMdns, "mDNS is listening, as {} at {}", host_name_,
                    local_ip_ ? local_ip_->to_string() : "no address of its own");
    return {};
}

void MdnsClient::stop() {
    if (!running_.load()) {
        return;
    }
    clear(running_);
    receiver_wakeup_.signal();

    // The threads go before the socket they use: closing it under a receive that waits on it
    // would race with whoever is given its number next.
    receiver_thread_.join();
    stop_announcing();
    stop_discovery();
    close_multicast_socket();

    const std::lock_guard lock(services_mutex_);
    discovered_services_.clear();
    DEGITX_LOG_INFO(kLogMdns, "mDNS stopped");
}

bool MdnsClient::is_running() const {
    return running_.load();
}

bool MdnsClient::wait_until(Clock::time_point when, const std::atomic<bool>& active) {
    std::unique_lock lock(stop_mutex_);
    return !stop_cv_.wait_until(lock, when, [&] { return !active.load() || !running_.load(); });
}

void MdnsClient::clear(std::atomic<bool>& flag) {
    {
        const std::lock_guard lock(stop_mutex_);
        flag.store(false);
    }
    stop_cv_.notify_all();
}

// ---- announcing ----

Status MdnsClient::announce_service(const std::string& instance_name, std::uint16_t port,
                                    const std::map<std::string, std::string>& txt) {
    if (!running_.load()) {
        return Error{Errc::invalid_state, "mDNS is not running"};
    }
    if (port == 0) {
        return Error{Errc::invalid_argument, "mDNS: a service needs a port"};
    }
    const std::string label = to_label(instance_name);
    const std::string name = (label.empty() ? "librats-node" : label) + "." + service_type_;

    dns::Message message{.response = true, .questions = {}, .answers = {}, .additionals = {}};
    message.answers = {
        {.name = service_type_, .data = dns::Ptr{name}},
        {.name = name, .data = dns::Srv{.host = host_name_, .port = port}},
        {.name = name, .data = txt},
    };
    if (local_ip_) {
        message.additionals = {{.name = host_name_, .data = *local_ip_}};
    }
    auto packet = dns::encode(message);
    if (!packet) {
        return std::move(packet).error().with_context("announcing '{}'", name);
    }
    {
        const std::lock_guard lock(announcement_mutex_);
        own_name_ = name;
        announcement_ = std::move(*packet);
    }
    if (!announcing_.exchange(true)) {
        DEGITX_LOG_INFO(kLogMdns, "Announcing '{}' on port {}", name, port);
        announcer_thread_ = std::thread(&MdnsClient::announcer_loop, this);
    }
    return {};
}

void MdnsClient::stop_announcing() {
    clear(announcing_);
    if (announcer_thread_.joinable()) {
        announcer_thread_.join();
    }
}

bool MdnsClient::is_announcing() const {
    return announcing_.load();
}

void MdnsClient::announcer_loop() {
    do {
        Bytes packet;
        {
            const std::lock_guard lock(announcement_mutex_);
            packet = announcement_;
        }
        if (const Status sent = send_multicast_packet(packet); !sent) {
            DEGITX_LOG_WARN(kLogMdns, "The service was not announced: {}", sent.error().message());
        }
    } while (wait_until(Clock::now() + announcement_interval_, announcing_));
}

void MdnsClient::answer_query(const dns::Message& query) {
    if (!announcing_.load()) {
        return;
    }
    Bytes answer;
    {
        const std::lock_guard lock(announcement_mutex_);
        const bool asked = std::ranges::any_of(query.questions, [&](const dns::Question& question) {
            const bool browsing =
                question.type == dns::RecordType::Ptr || question.type == dns::RecordType::Any;
            return dns::same_name(question.name, own_name_) ||
                   (browsing && dns::same_name(question.name, service_type_));
        });
        if (!asked) {
            return;
        }
        answer = announcement_;
    }
    // A random wait, so that the answers of several hosts do not collide. One answer, however
    // often the query asks.
    const std::chrono::milliseconds wait(degitx::uniform_int(rng_, 20, 120));
    if (!wait_until(Clock::now() + wait, announcing_)) {
        return;
    }
    if (const Status sent = send_multicast_packet(answer); !sent) {
        DEGITX_LOG_WARN(kLogMdns, "A query was not answered: {}", sent.error().message());
    }
}

// ---- discovery ----

Status MdnsClient::start_discovery() {
    if (!running_.load()) {
        return Error{Errc::invalid_state, "mDNS is not running"};
    }
    if (!discovering_.exchange(true)) {
        querier_thread_ = std::thread(&MdnsClient::querier_loop, this);
    }
    return {};
}

void MdnsClient::stop_discovery() {
    clear(discovering_);
    if (querier_thread_.joinable()) {
        querier_thread_.join();
    }
}

bool MdnsClient::is_discovering() const {
    return discovering_.load();
}

void MdnsClient::querier_loop() {
    do {
        if (const Status sent = query_services(); !sent) {
            DEGITX_LOG_WARN(kLogMdns, "No query for services: {}", sent.error().message());
        }
        forget_old_services();
    } while (wait_until(Clock::now() + query_interval_, discovering_));
}

Status MdnsClient::query_services() {
    if (!running_.load()) {
        return Error{Errc::invalid_state, "mDNS is not running"};
    }
    dns::Message query;
    query.questions = {{.name = service_type_, .type = dns::RecordType::Ptr}};
    DEGITX_TRY_ASSIGN(const Bytes packet, dns::encode(query));
    return send_multicast_packet(packet);
}

std::vector<MdnsService> MdnsClient::get_discovered_services() const {
    const std::lock_guard lock(services_mutex_);
    std::vector<MdnsService> services;
    services.reserve(discovered_services_.size());
    for (const auto& [name, service] : discovered_services_) {
        services.push_back(service);
    }
    return services;
}

void MdnsClient::forget_old_services() {
    const auto oldest = Clock::now() - kForgetAfter;
    const std::lock_guard lock(services_mutex_);
    std::erase_if(discovered_services_,
                  [&](const auto& entry) { return entry.second.last_seen < oldest; });
}

void MdnsClient::add_or_update_service(const MdnsService& service) {
    bool is_new = false;
    {
        const std::lock_guard lock(services_mutex_);
        const auto known = discovered_services_.find(service.service_name);
        is_new = known == discovered_services_.end();
        if (!is_new) {
            known->second = service;
        } else if (discovered_services_.size() < kMaxServices) {
            discovered_services_.emplace(service.service_name, service);
        } else {
            DEGITX_LOG_DEBUG(kLogMdns, "Ignoring {}: too many services", service.service_name);
            return;
        }
    }
    if (is_new) {
        DEGITX_LOG_INFO(kLogMdns, "Discovered {} at {}", service.service_name,
                        service.address.to_string());
    }
    if (!service_callback_) {
        return;
    }
    // librats throws nothing, but the callback is the application's code.
    try {
        service_callback_(service, is_new);
    } catch (const std::exception& e) {
        DEGITX_LOG_ERROR(kLogMdns, "The service callback threw: {}", e.what());
    } catch (...) {
        DEGITX_LOG_ERROR(kLogMdns, "The service callback threw an unknown exception");
    }
}

// ---- receiving ----

void MdnsClient::receiver_loop() {
    // The wait has no timeout: stop() ends it through the pipe, and an idle client is never
    // woken. Only without the pipe does it have to look at running_ now and then.
    const socket_t interrupt_fd = receiver_wakeup_.fd();
    constexpr int kFallbackTimeoutMs = 100;
    const int timeout_ms = is_valid_socket(interrupt_fd) ? -1 : kFallbackTimeoutMs;

    // One failed receive says little; a dead socket fails at once every time, and without a limit
    // this loop would spin.
    constexpr int kMaxConsecutiveErrors = 10;
    int consecutive_errors = 0;

    while (running_.load()) {
        Address sender;
        bool failed = false;
        const Bytes packet = receive_udp_data(multicast_socket_, dns::kMaxMessageSize, sender,
                                              timeout_ms, interrupt_fd, &failed);
        if (failed) {
            if (++consecutive_errors == kMaxConsecutiveErrors) {
                DEGITX_LOG_ERROR(kLogMdns,
                                 "mDNS stops listening: its socket failed {} times in "
                                 "a row",
                                 consecutive_errors);
                return;
            }
            continue;
        }
        consecutive_errors = 0;
        if (packet.empty()) {
            receiver_wakeup_.drain(); // an unread byte would end every later wait
            continue;
        }
        // Packets from this host's own address count too: another node here sends from the same
        // one. Our own announcement is recognized by its name.
        handle_packet(packet, sender.ip);
    }
}

void MdnsClient::handle_packet(ByteView packet, const IpAddress& sender) {
    const auto message = dns::decode(packet);
    if (!message) {
        DEGITX_LOG_DEBUG(kLogMdns, "Ignoring {} bytes from {}: {}", packet.size(),
                         sender.to_string(), message.error().message());
        return;
    }
    if (!message->response) {
        answer_query(*message);
        return;
    }
    for (const MdnsService& service : find_services(*message, service_type_, sender)) {
        {
            const std::lock_guard lock(announcement_mutex_);
            if (dns::same_name(service.service_name, own_name_)) {
                continue;
            }
        }
        add_or_update_service(service);
    }
}

// ---- the socket ----

Status MdnsClient::create_multicast_socket() {
    multicast_socket_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (!is_valid_socket(multicast_socket_)) {
        return last_socket_error().with_context("creating the multicast socket");
    }
    // The system's own mDNS service has the port too.
    constexpr int kOn = 1;
    if (!set_option(multicast_socket_, SOL_SOCKET, SO_REUSEADDR, kOn)) {
        DEGITX_LOG_WARN(kLogMdns, "SO_REUSEADDR: {}", last_socket_error().message());
    }
#ifdef SO_REUSEPORT
    if (!set_option(multicast_socket_, SOL_SOCKET, SO_REUSEPORT, kOn)) {
        DEGITX_LOG_WARN(kLogMdns, "SO_REUSEPORT: {}", last_socket_error().message());
    }
#endif
    sockaddr_storage any{};
    const socklen_t size =
        to_sockaddr({.ip = IpAddress::any(IpFamily::v4), .port = kMulticastGroup.port},
                    AddressFamily::IPv4, any);
    if (bind(multicast_socket_, reinterpret_cast<const sockaddr*>(&any), size) != 0) {
        Error error = last_socket_error(); // before close_socket() can overwrite it
        close_socket(multicast_socket_);
        multicast_socket_ = RATS_INVALID_SOCKET;
        return std::move(error).with_context("binding UDP port {}", kMulticastGroup.port);
    }
    return {};
}

Status MdnsClient::join_multicast_group() {
    // Without an address of our own the system picks the interface.
    const in_addr interface_address = to_in_addr(local_ip_.value_or(IpAddress::any(IpFamily::v4)));
    ip_mreq membership{};
    membership.imr_multiaddr = to_in_addr(kMulticastGroup.ip);
    membership.imr_interface = interface_address;
    if (!set_option(multicast_socket_, IPPROTO_IP, IP_ADD_MEMBERSHIP, membership)) {
        return last_socket_error().with_context("joining {}", kMulticastGroup.ip.to_string());
    }
    if (!set_option(multicast_socket_, IPPROTO_IP, IP_MULTICAST_IF, interface_address)) {
        DEGITX_LOG_WARN(kLogMdns, "IP_MULTICAST_IF: {}", last_socket_error().message());
    }
    constexpr int kTtl = 255; // what RFC 6762 asks for
    if (!set_option(multicast_socket_, IPPROTO_IP, IP_MULTICAST_TTL, kTtl)) {
        DEGITX_LOG_WARN(kLogMdns, "IP_MULTICAST_TTL: {}", last_socket_error().message());
    }
    // Two nodes on one host hear each other only if multicast loops back.
    constexpr int kOn = 1;
    if (!set_option(multicast_socket_, IPPROTO_IP, IP_MULTICAST_LOOP, kOn)) {
        DEGITX_LOG_WARN(kLogMdns, "IP_MULTICAST_LOOP: {}", last_socket_error().message());
    }
    return {};
}

void MdnsClient::close_multicast_socket() {
    if (is_valid_socket(multicast_socket_)) {
        close_socket(multicast_socket_); // which leaves the group
        multicast_socket_ = RATS_INVALID_SOCKET;
    }
}

Status MdnsClient::send_multicast_packet(const Bytes& packet) const {
    sockaddr_storage group{};
    const socklen_t size = to_sockaddr(kMulticastGroup, AddressFamily::IPv4, group);
    const auto sent =
        sendto(multicast_socket_, reinterpret_cast<const char*>(packet.data()),
               socket_io_length(packet.size()), 0, reinterpret_cast<const sockaddr*>(&group), size);
    if (sent < 0) {
        return last_socket_error().with_context("sending to {}", kMulticastGroup.to_string());
    }
    return {}; // a datagram goes out whole or not at all
}

} // namespace librats
