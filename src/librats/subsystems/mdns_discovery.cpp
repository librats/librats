#include "librats/subsystems/mdns_discovery.h"

#include "librats/core/log.h"
#include "librats/mdns/mdns.h"
#include "librats/node/host_events.h"
#include "librats/node/node_context.h"

#include <degitx/async/event_loop.hpp>

#include <algorithm>
#include <format>
#include <future>
#include <string_view>
#include <utility>

namespace librats {

namespace {

constexpr std::string_view kNamePrefix = "rats-";
constexpr const char* kIdKey = "id"; // a TXT record: the node's PeerId::short_hex()

// The short id of the node behind a service: what it says, else, for nodes that do not say yet,
// what their name is made of. Empty if neither tells.
std::string_view short_id(const MdnsService& service) {
    if (const auto id = service.txt_records.find(kIdKey); id != service.txt_records.end()) {
        return id->second;
    }
    const std::string_view name = service.service_name;
    return name.starts_with(kNamePrefix) ? name.substr(0, name.find('.')).substr(kNamePrefix.size())
                                         : std::string_view{};
}

} // namespace

// ---- whom to dial ----

std::optional<Address> MdnsDiscovery::Heard::announced(const std::string& name,
                                                       const Address& address, bool connected,
                                                       Clock::time_point now) {
    auto it = nodes_.find(name);
    if (it == nodes_.end()) {
        std::erase_if(nodes_, [now](const auto& entry) {
            return now - entry.second.heard_at > kForgetAfter;
        });
        if (nodes_.size() >= kMaxNodes) {
            return std::nullopt;
        }
        it = nodes_.emplace(name, Node{}).first;
    }
    Node& node = it->second;
    node.heard_at = now;

    const bool is_new = std::erase(node.addresses, address) == 0;
    node.addresses.insert(node.addresses.begin(), address);
    if (node.addresses.size() > kMaxAddresses) {
        node.addresses.pop_back();
    }
    if (connected) {
        // Once it is gone, it is dialed as soon as it is heard again.
        node.untried.clear();
        node.dialed.reset();
        node.dial_next = now;
        node.pause = kFirstPause;
        return std::nullopt;
    }
    if (is_new && node.dialed) {
        // It moved, or was started anew: what failed at its old address may not at this one.
        node.pause = kFirstPause;
        node.dial_next = (std::min)(node.dial_next, node.dialed_at + node.pause);
    }
    if (now < node.dial_next) {
        return std::nullopt;
    }
    node.untried.assign(node.addresses.begin() + 1, node.addresses.end());
    node.dialed = address;
    node.dialed_at = now;
    node.dial_next = now + node.pause;
    node.pause = (std::min)(node.pause * 2, Clock::duration{kLongestPause});
    return address;
}

std::optional<Address> MdnsDiscovery::Heard::failed(const Address& address) {
    for (auto& [name, node] : nodes_) {
        if (node.dialed != address) {
            continue;
        }
        if (node.untried.empty()) {
            return std::nullopt;
        }
        node.dialed = node.untried.front();
        node.untried.erase(node.untried.begin());
        return node.dialed;
    }
    return std::nullopt;
}

// ---- the subsystem ----

MdnsDiscovery::MdnsDiscovery() : MdnsDiscovery(Config()) {}

MdnsDiscovery::MdnsDiscovery(Config config)
    : MdnsDiscovery(std::move(config), degitx::net::network_interfaces) {}

MdnsDiscovery::MdnsDiscovery(Config config, Interfaces interfaces)
    : config_(std::move(config)), interfaces_(std::move(interfaces)) {}

MdnsDiscovery::~MdnsDiscovery() = default;

void MdnsDiscovery::attach(NodeContext& ctx) {
    network_ = &ctx.network;
    runtime_ = &ctx.runtime;
    network_->on_dial_failed([this](const Address& address) { on_dial_failed(address); });
    // There is none before start(): the node watches the network only once its subsystems run.
    ctx.events.on<NetworkChanged>([this](const NetworkChanged&) {
        {
            // Where the others were, nobody may be now, or somebody else.
            const std::lock_guard lock(mutex_);
            heard_.clear();
        }
        runtime_->loop().post([this] { client_->network_changed(); });
    });
}

Status MdnsDiscovery::start() {
    const std::string id = network_->local_id().short_hex();
    client_ = std::make_unique<MdnsClient>(
        MdnsConfig{.instance_name = config_.instance_name.empty()
                                        ? std::format("{}{}", kNamePrefix, id)
                                        : config_.instance_name,
                   .port = network_->listen_port(),
                   .txt = {{kIdKey, id}}},
        [this](const MdnsService& service) { on_service(service); }, interfaces_);

    degitx::async::EventLoop& loop = runtime_->loop();
    std::promise<Status> opened;
    loop.post([&] { opened.set_value(client_->open(loop)); });
    if (Status open = opened.get_future().get(); !open) {
        client_.reset();
        return std::move(open).error().with_context("mDNS");
    }
    tasks_.emplace(loop);
    tasks_->spawn(client_->run(runtime_->pool()));
    return {};
}

void MdnsDiscovery::stop() {
    tasks_.reset();
    client_.reset();
    const std::lock_guard lock(mutex_);
    heard_.clear();
}

bool MdnsDiscovery::is_running() const {
    return tasks_.has_value();
}

void MdnsDiscovery::on_service(const MdnsService& service) {
    const std::string_view id = short_id(service);
    const bool connected = std::ranges::any_of(
        network_->connected_peers(), [id](const PeerId& peer) { return peer.short_hex() == id; });
    std::optional<Address> dial;
    {
        const std::lock_guard lock(mutex_);
        dial =
            heard_.announced(service.service_name, service.address, connected, Heard::Clock::now());
    }
    if (dial) {
        DEGITX_LOG_INFO(kLogMdnsDiscovery, "Dialing {} at {}", service.service_name,
                        dial->to_string());
        network_->connect(*dial);
    }
}

void MdnsDiscovery::on_dial_failed(const Address& address) {
    std::optional<Address> other;
    {
        const std::lock_guard lock(mutex_);
        other = heard_.failed(address);
    }
    if (other) {
        DEGITX_LOG_DEBUG(kLogMdnsDiscovery, "Nobody at {}; dialing {}", address.to_string(),
                         other->to_string());
        network_->connect(*other);
    }
}

} // namespace librats
