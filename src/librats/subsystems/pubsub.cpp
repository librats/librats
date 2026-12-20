#include "librats/subsystems/pubsub.h"

#include "librats/core/log.h"
#include "librats/node/node_context.h"

#include <degitx/async/sleep.hpp>
#include <degitx/core/byte_io.hpp>
#include <degitx/core/hash.hpp>
#include <degitx/sys/random.hpp>

#include <algorithm>
#include <iterator>
#include <span>

namespace librats {

namespace async = degitx::async;

namespace {

constexpr std::uint8_t kPublish = 0;
constexpr std::uint8_t kSubscribe = 1;
constexpr std::uint8_t kUnsubscribe = 2;
constexpr std::uint8_t kGraft = 3;
constexpr std::uint8_t kPrune = 4;
constexpr std::uint8_t kIHave = 5;
constexpr std::uint8_t kIWant = 6;

using MessageId = std::array<std::uint8_t, PeerId::kSize + 8>;
constexpr std::size_t kIdSize = PeerId::kSize + 8;
constexpr std::size_t kMaxIds = 0xFFFF; // in one message

// What the topics of one peer may take here, names and all: room for more than 20 000 of an
// ordinary length.
constexpr std::size_t kMaxTopicBytes = std::size_t{4} << 20U;
constexpr std::size_t kTopicOverhead = 128;

std::uint64_t secret_seed() {
    static const std::uint64_t kSeed = degitx::sys::secure_random_u64();
    return kSeed;
}

bool topic_fits(const std::string& topic) {
    if (topic.size() <= PubSub::kMaxTopicSize) {
        return true;
    }
    DEGITX_LOG_ERROR(kLogPubsub, "A topic name of {} bytes is longer than the {} allowed",
                     topic.size(), PubSub::kMaxTopicSize);
    return false;
}

// ---- The messages on the wire ----

void append_topic(Bytes& out, std::string_view topic) {
    degitx::append_be(out, static_cast<std::uint16_t>(topic.size())); // see topic_fits()
    out.insert(out.end(), topic.begin(), topic.end());
}

void append_ids(Bytes& out, std::span<const MessageId> ids) {
    ids = ids.first((std::min)(ids.size(), kMaxIds));
    degitx::append_be(out, static_cast<std::uint16_t>(ids.size()));
    for (const MessageId& id : ids) {
        out.insert(out.end(), id.begin(), id.end());
    }
}

Bytes about_topic(std::uint8_t op, std::string_view topic) {
    Bytes message{op};
    append_topic(message, topic);
    return message;
}

Bytes ihave_message(std::string_view topic, std::span<const MessageId> ids) {
    Bytes message = about_topic(kIHave, topic);
    append_ids(message, ids);
    return message;
}

Bytes publish_message(const MessageId& id, std::string_view topic, ByteView data) {
    // The head by construction rather than reserve() and push_back(): GCC at -O2 and above reports
    // a false -Wfree-nonheap-object on those.
    Bytes message(1 + kIdSize);
    message[0] = kPublish;
    std::ranges::copy(id, message.begin() + 1);
    message.reserve(message.size() + 2 + topic.size() + data.size());
    append_topic(message, topic);
    message.insert(message.end(), data.begin(), data.end());
    return message;
}

std::optional<std::string_view> read_topic(degitx::ByteReader& in) {
    const auto size = in.read_be<std::uint16_t>();
    return size ? in.read_string(*size) : std::nullopt;
}

std::optional<MessageId> read_id(degitx::ByteReader& in) {
    const auto bytes = in.read_bytes(kIdSize);
    if (!bytes) {
        return std::nullopt;
    }
    MessageId id{};
    std::ranges::copy(to_uint8(*bytes), id.begin());
    return id;
}

// All of them, or nothing.
std::optional<std::vector<MessageId>> read_ids(degitx::ByteReader& in) {
    const auto count = in.read_be<std::uint16_t>();
    if (!count || in.remaining() < *count * kIdSize) {
        return std::nullopt;
    }
    std::vector<MessageId> ids;
    ids.reserve(*count);
    while (ids.size() < *count) {
        const auto id = read_id(in);
        if (!id) {
            return std::nullopt;
        }
        ids.push_back(*id);
    }
    return ids;
}

// A PUBLISH. The topic and the data point into the message.
struct Published {
    PeerId origin;
    MessageId id;
    std::string_view topic;
    ByteView data;
};

std::optional<Published> read_publish(ByteView message) {
    degitx::ByteReader in(message.as_bytes());
    const auto op = in.read_be<std::uint8_t>();
    const auto id = read_id(in);
    const auto topic = read_topic(in);
    if (!op || !id || !topic) {
        return std::nullopt;
    }
    degitx::ByteReader in_id(std::as_bytes(std::span(*id)));
    return Published{.origin = read_peer_id(in_id).value_or(PeerId{}),
                     .id = *id,
                     .topic = *topic,
                     .data = to_uint8(in.remaining_bytes())};
}

template <class Peers>
std::vector<PeerId> those_not_in(const Peers& others, const Peers& peers) {
    std::vector<PeerId> left;
    for (const PeerId& id : peers) {
        if (!others.contains(id)) {
            left.push_back(id);
        }
    }
    return left;
}

} // namespace

std::size_t PubSub::SecretHash::operator()(std::string_view topic) const noexcept {
    return static_cast<std::size_t>(degitx::hash_bytes(topic, secret_seed()));
}

std::size_t PubSub::SecretHash::operator()(const MessageId& id) const noexcept {
    return static_cast<std::size_t>(
        degitx::hash_bytes(std::as_bytes(std::span(id)), secret_seed()));
}

// ---- The subsystem ----

PubSub::PubSub() : PubSub(Config()) {}

PubSub::PubSub(Config config)
    : config_(config),
      seqno_(degitx::sys::secure_random_u64()),
      random_(degitx::sys::secure_random_u64()) {}

PubSub::~PubSub() = default;

void PubSub::attach(NodeContext& ctx) {
    network_ = &ctx.network;
    runtime_ = &ctx.runtime;
    network_->on(MessageType::Gossip,
                 [this](const Peer& peer, ByteView payload) { on_message(peer.id(), payload); });
    network_->on_peer_connected([this](const Peer& peer) { on_connected(peer.id()); });
    network_->on_peer_rerouted([this](const Peer& peer) { on_rerouted(peer.id()); });
    network_->on_peer_disconnected([this](const PeerId& id, CloseReason) { on_disconnected(id); });
}

Status PubSub::start() {
    tasks_.emplace(runtime_->loop());
    tasks_->spawn(beat());
    return {};
}

void PubSub::stop() {
    tasks_.reset();

    // The peers go with the run. The subscriptions are the application's and stay, and so do the
    // ids of the messages there were, which peers may offer again.
    const std::lock_guard lock(mutex_);
    std::erase_if(topics_, [](const auto& topic) { return !topic.second.subscription; });
    for (auto& [name, topic] : topics_) {
        topic.subscribers.clear();
        topic.mesh.clear();
    }
    topic_bytes_.clear();
    for (; dropped_ < order_.size(); ++dropped_) {
        drop(messages_[order_[dropped_]]);
    }
}

// ---- For the application ----

void PubSub::subscribe(const std::string& topic, Handler handler) {
    if (!topic_fits(topic)) {
        return;
    }
    auto subscription = std::make_shared<const Subscription>(topic, std::move(handler));
    Outbox grafts;
    {
        const std::lock_guard lock(mutex_);
        Topic& state = topics_[topic];
        std::swap(state.subscription, subscription);
        if (subscription) {
            return; // it was subscribed before: only the handler is another
        }
        state.fanout.clear();
        keep_mesh(topic, state, grafts);
    }
    if (network_ != nullptr) {
        network_->broadcast(MessageType::Gossip, ByteView(about_topic(kSubscribe, topic)));
        send(grafts);
    }
}

void PubSub::unsubscribe(const std::string& topic) {
    std::shared_ptr<const Subscription> subscription; // destroyed once mutex_ is free
    std::vector<PeerId> mesh;
    {
        const std::lock_guard lock(mutex_);
        const auto it = topics_.find(topic);
        if (it == topics_.end() || !it->second.subscription) {
            return;
        }
        subscription = std::move(it->second.subscription);
        mesh.assign(it->second.mesh.begin(), it->second.mesh.end());
        it->second.mesh.clear();
        if (it->second.subscribers.empty()) {
            topics_.erase(it);
        }
    }
    if (network_ != nullptr) {
        network_->broadcast(MessageType::Gossip, ByteView(about_topic(kUnsubscribe, topic)));
        send(mesh, ByteView(about_topic(kPrune, topic)));
    }
}

void PubSub::publish(const std::string& topic, ByteView data) {
    if (network_ == nullptr || !topic_fits(topic)) {
        return;
    }
    MessageId id{};
    std::ranges::copy(network_->local_id().bytes(), id.begin());
    degitx::write_be<std::uint64_t>(&id[PeerId::kSize], seqno_++);
    const auto message = std::make_shared<const Bytes>(publish_message(id, topic, data));

    std::vector<PeerId> peers;
    std::shared_ptr<const Subscription> subscription;
    {
        const std::lock_guard lock(mutex_);
        remember(id); // a peer may offer it to us
        if (Topic* const state = find(topic)) {
            subscription = state->subscription;
            if (subscription) {
                keep(id, message);
                peers.assign(state->mesh.begin(), state->mesh.end());
            } else {
                for (const PeerId& peer :
                     pick(those_not_in(state->fanout, state->subscribers),
                          config_.fanout_size - static_cast<int>(state->fanout.size()))) {
                    state->fanout.insert(peer);
                }
                state->published_at = Clock::now();
                peers.assign(state->fanout.begin(), state->fanout.end());
            }
        }
    }
    // The peers first: the handler may publish an answer.
    send(peers, ByteView(*message));
    if (subscription && subscription->handler) {
        subscription->handler(network_->local_id(), topic, data);
    }
}

void PubSub::set_validator(const std::string& topic, Validator validator) {
    std::shared_ptr<const Validator> shared; // in the end the last one, once mutex_ is free
    if (validator) {
        shared = std::make_shared<const Validator>(std::move(validator));
    }
    const std::lock_guard lock(mutex_);
    if (shared) {
        std::swap(validators_[topic], shared);
    } else if (const auto it = validators_.find(topic); it != validators_.end()) {
        shared = std::move(it->second);
        validators_.erase(it);
    }
}

bool PubSub::is_subscribed(const std::string& topic) const {
    const std::lock_guard lock(mutex_);
    const Topic* const state = find(topic);
    return state != nullptr && state->subscription != nullptr;
}

std::vector<std::string> PubSub::subscribed_topics() const {
    const std::lock_guard lock(mutex_);
    std::vector<std::string> names;
    for (const auto& [name, topic] : topics_) {
        if (topic.subscription) {
            names.push_back(name);
        }
    }
    return names;
}

std::vector<PeerId> PubSub::peers_for_topic(const std::string& topic) const {
    const std::lock_guard lock(mutex_);
    const Topic* const state = find(topic);
    return state == nullptr
               ? std::vector<PeerId>()
               : std::vector<PeerId>(state->subscribers.begin(), state->subscribers.end());
}

std::vector<PeerId> PubSub::mesh_peers(const std::string& topic) const {
    const std::lock_guard lock(mutex_);
    const Topic* const state = find(topic);
    return state == nullptr ? std::vector<PeerId>()
                            : std::vector<PeerId>(state->mesh.begin(), state->mesh.end());
}

// ---- The peers ----

void PubSub::on_connected(const PeerId& id) {
    for (const std::string& topic : subscribed_topics()) {
        network_->send(id, MessageType::Gossip, ByteView(about_topic(kSubscribe, topic)));
    }
}

// What was on its way to the peer may be lost, and it would never know.
void PubSub::on_rerouted(const PeerId& id) {
    Outbox out;
    {
        const std::lock_guard lock(mutex_);
        const Offers recent = offers(config_.history_length);
        for (const auto& [name, topic] : topics_) {
            if (!topic.subscription) {
                continue;
            }
            out.emplace_back(id, about_topic(kSubscribe, name));
            if (topic.mesh.contains(id)) {
                out.emplace_back(id, about_topic(kGraft, name));
            }
            const auto ids = recent.find(name);
            if (ids != recent.end() && topic.subscribers.contains(id)) {
                out.emplace_back(id, ihave_message(name, ids->second));
            }
        }
    }
    send(out);
}

void PubSub::on_disconnected(const PeerId& id) {
    const std::lock_guard lock(mutex_);
    std::erase_if(topics_, [&](auto& entry) {
        auto& [name, topic] = entry;
        drop_subscriber(id, name, topic);
        return !topic.subscription && topic.subscribers.empty();
    });
    topic_bytes_.erase(id);
}

void PubSub::on_message(const PeerId& from, ByteView payload) {
    degitx::ByteReader in(payload.as_bytes());
    const auto op = in.read_be<std::uint8_t>();
    if (!op) {
        return;
    }
    if (*op == kPublish) {
        on_publish(from, payload);
        return;
    }
    if (*op == kIWant) {
        if (const auto ids = read_ids(in)) {
            on_iwant(from, *ids);
        }
        return;
    }
    // The others are about a topic, which they name first.
    const auto topic = read_topic(in);
    if (!topic || topic->empty()) {
        return;
    }
    switch (*op) {
    case kSubscribe:
        on_subscribe(from, *topic);
        break;
    case kUnsubscribe:
        on_unsubscribe(from, *topic);
        break;
    case kGraft:
        on_graft(from, *topic);
        break;
    case kPrune:
        on_prune(from, *topic);
        break;
    case kIHave:
        if (const auto ids = read_ids(in)) {
            on_ihave(from, *topic, *ids);
        }
        break;
    default:
        break; // of a later version
    }
}

void PubSub::on_publish(const PeerId& from, ByteView message) {
    const auto published = read_publish(message);
    if (!published || published->origin == network_->local_id()) {
        return;
    }
    std::shared_ptr<const Subscription> subscription;
    std::shared_ptr<const Validator> validator;
    {
        const std::lock_guard lock(mutex_);
        const Topic* const topic = find(published->topic);
        if (topic == nullptr || !topic->subscription || !remember(published->id)) {
            return;
        }
        subscription = topic->subscription;
        auto it = validators_.find(published->topic);
        if (it == validators_.end()) {
            it = validators_.find(std::string_view());
        }
        if (it != validators_.end()) {
            validator = it->second;
        }
    }
    if (validator && (*validator)(published->origin, subscription->topic, published->data) !=
                         ValidationResult::Accept) {
        return;
    }

    auto kept = std::make_shared<const Bytes>(message.to_bytes());
    std::vector<PeerId> peers;
    {
        const std::lock_guard lock(mutex_);
        const Topic* const topic = find(published->topic);
        if (topic == nullptr || !topic->subscription) {
            return; // not any more
        }
        keep(published->id, std::move(kept));
        for (const PeerId& id : topic->mesh) {
            if (id != from && id != published->origin) {
                peers.push_back(id);
            }
        }
    }
    send(peers, message);
    if (subscription->handler) {
        subscription->handler(published->origin, subscription->topic, published->data);
    }
}

void PubSub::on_subscribe(const PeerId& from, std::string_view topic) {
    Outbox grafts;
    {
        const std::lock_guard lock(mutex_);
        const auto it = topics_.try_emplace(std::string(topic)).first;
        if (add_subscriber(from, topic, it->second)) {
            keep_mesh(topic, it->second, grafts);
        } else if (!it->second.subscription && it->second.subscribers.empty()) {
            topics_.erase(it);
        }
    }
    send(grafts);
}

void PubSub::on_unsubscribe(const PeerId& from, std::string_view topic) {
    const std::lock_guard lock(mutex_);
    const auto it = topics_.find(topic);
    if (it == topics_.end()) {
        return;
    }
    drop_subscriber(from, topic, it->second);
    if (!it->second.subscription && it->second.subscribers.empty()) {
        topics_.erase(it);
    }
}

void PubSub::on_graft(const PeerId& from, std::string_view topic) {
    {
        const std::lock_guard lock(mutex_);
        Topic* const state = find(topic);
        if (state != nullptr && state->subscription) {
            if (add_subscriber(from, topic, *state)) {
                state->mesh.insert(from);
            }
            return;
        }
    }
    // It takes us for a subscriber: our UNSUBSCRIBE has not reached it.
    network_->send(from, MessageType::Gossip, ByteView(about_topic(kUnsubscribe, topic)));
    network_->send(from, MessageType::Gossip, ByteView(about_topic(kPrune, topic)));
}

void PubSub::on_prune(const PeerId& from, std::string_view topic) {
    const std::lock_guard lock(mutex_);
    if (Topic* const state = find(topic)) {
        state->mesh.erase(from);
    }
}

void PubSub::on_ihave(const PeerId& from, std::string_view topic,
                      const std::vector<MessageId>& ids) {
    std::vector<MessageId> missed;
    {
        const std::lock_guard lock(mutex_);
        const Topic* const state = find(topic);
        if (state == nullptr || !state->subscription) {
            return;
        }
        std::ranges::copy_if(ids, std::back_inserter(missed),
                             [this](const MessageId& id) { return !messages_.contains(id); });
    }
    if (!missed.empty()) {
        Bytes message{kIWant};
        append_ids(message, missed);
        network_->send(from, MessageType::Gossip, ByteView(message));
    }
}

void PubSub::on_iwant(const PeerId& from, const std::vector<MessageId>& ids) {
    std::vector<MessageBytes> messages;
    {
        std::unordered_set<MessageId, SecretHash> wanted; // each once
        const std::lock_guard lock(mutex_);
        for (const MessageId& id : ids) {
            const auto it = messages_.find(id);
            if (it != messages_.end() && it->second.bytes && wanted.insert(id).second) {
                messages.push_back(it->second.bytes);
            }
        }
    }
    for (const MessageBytes& message : messages) {
        if (!network_->peer_writable(from)) {
            break; // it can ask again for the rest
        }
        network_->send(from, MessageType::Gossip, ByteView(*message));
    }
}

void PubSub::send(const Outbox& out) {
    for (const auto& [to, message] : out) {
        network_->send(to, MessageType::Gossip, ByteView(message));
    }
}

void PubSub::send(const std::vector<PeerId>& peers, ByteView message) {
    for (const PeerId& id : peers) {
        network_->send(id, MessageType::Gossip, message);
    }
}

// ---- The heartbeat ----

async::Task<void> PubSub::beat() {
    while (co_await async::sleep_for(config_.heartbeat_interval)) {
        heartbeat();
    }
}

void PubSub::heartbeat() {
    Outbox out;
    {
        const std::lock_guard lock(mutex_);
        const Clock::time_point now = Clock::now();
        std::vector<std::pair<std::string_view, std::vector<PeerId>>> listeners;
        for (auto& [name, topic] : topics_) {
            if (topic.subscription) {
                keep_mesh(name, topic, out);
                auto peers =
                    pick(those_not_in(topic.mesh, topic.subscribers), config_.gossip_factor);
                if (!peers.empty()) {
                    listeners.emplace_back(name, std::move(peers));
                }
            } else if (now - topic.published_at >= config_.fanout_ttl) {
                topic.fanout.clear();
            }
        }
        if (!listeners.empty()) {
            const Offers recent = offers(config_.history_gossip);
            for (const auto& [name, peers] : listeners) {
                const auto ids = recent.find(name);
                if (ids == recent.end()) {
                    continue;
                }
                const Bytes message = ihave_message(name, ids->second);
                for (const PeerId& id : peers) {
                    out.emplace_back(id, message);
                }
            }
        }
        ++heartbeat_;
        forget_old();
    }
    send(out);
}

// ---- The topics; with mutex_ held ----

PubSub::Topic* PubSub::find(std::string_view topic) {
    const auto it = topics_.find(topic);
    return it == topics_.end() ? nullptr : &it->second;
}

const PubSub::Topic* PubSub::find(std::string_view topic) const {
    const auto it = topics_.find(topic);
    return it == topics_.end() ? nullptr : &it->second;
}

// Whether the peer is one of them now. Not if it has too many topics already.
bool PubSub::add_subscriber(const PeerId& id, std::string_view name, Topic& topic) {
    if (topic.subscribers.contains(id)) {
        return true;
    }
    std::size_t& used = topic_bytes_[id];
    const std::size_t takes = name.size() + kTopicOverhead;
    if (used + takes > kMaxTopicBytes) {
        DEGITX_LOG_DEBUG(kLogPubsub, "Peer {} has too many topics; one more ignored",
                         id.short_hex());
        return false;
    }
    used += takes;
    topic.subscribers.insert(id);
    return true;
}

void PubSub::drop_subscriber(const PeerId& id, std::string_view name, Topic& topic) {
    if (topic.subscribers.erase(id) == 0) {
        return;
    }
    topic_bytes_[id] -= name.size() + kTopicOverhead;
    topic.mesh.erase(id);
    topic.fanout.erase(id);
}

// Takes peers into the mesh, or lets some go.
void PubSub::keep_mesh(std::string_view name, Topic& topic, Outbox& out) {
    if (!topic.subscription) {
        return;
    }
    const int size = static_cast<int>(topic.mesh.size());
    if (size < config_.mesh_low) {
        for (const PeerId& id :
             pick(those_not_in(topic.mesh, topic.subscribers), config_.mesh_target - size)) {
            topic.mesh.insert(id);
            out.emplace_back(id, about_topic(kGraft, name));
        }
    } else if (size > config_.mesh_high) {
        for (const PeerId& id :
             pick({topic.mesh.begin(), topic.mesh.end()}, size - config_.mesh_target)) {
            topic.mesh.erase(id);
            out.emplace_back(id, about_topic(kPrune, name));
        }
    }
}

// Up to `count` of them, at random.
std::vector<PeerId> PubSub::pick(std::vector<PeerId> peers, int count) {
    const std::size_t wanted = count > 0 ? static_cast<std::size_t>(count) : 0;
    if (peers.size() > wanted) {
        degitx::shuffle(random_, peers);
        peers.resize(wanted);
    }
    return peers;
}

// ---- The messages there were; with mutex_ held ----

// Whether it is new.
bool PubSub::remember(const MessageId& id) {
    const Message message{.heartbeat = heartbeat_, .bytes = nullptr, .dropped = false};
    if (!messages_.try_emplace(id, message).second) {
        return false;
    }
    order_.push_back(id);
    forget_old();
    return true;
}

// Keeps a message just remembered, for peers to ask for.
void PubSub::keep(const MessageId& id, MessageBytes message) {
    const auto it = messages_.find(id);
    if (it == messages_.end() || it->second.dropped) {
        return; // its validator took long
    }
    message_bytes_ += message->size();
    it->second.bytes = std::move(message);
    forget_old();
}

void PubSub::drop(Message& message) {
    if (message.bytes) {
        message_bytes_ -= message.bytes->size();
        message.bytes.reset();
    }
    message.dropped = true;
}

void PubSub::forget_old() {
    const auto is_old = [this](const Message& message) {
        return std::cmp_greater_equal(heartbeat_ - message.heartbeat, config_.history_length);
    };
    for (; dropped_ < order_.size(); ++dropped_) {
        Message& message = messages_[order_[dropped_]];
        const bool is_last = dropped_ + 1 == order_.size(); // which stays, however large
        if (!is_old(message) && (is_last || message_bytes_ <= config_.history_bytes)) {
            break;
        }
        drop(message);
    }
    while (order_.size() > config_.seen_limit) {
        const auto it = messages_.find(order_.front());
        if (!is_old(it->second)) {
            break;
        }
        messages_.erase(it);
        order_.pop_front();
        --dropped_; // what is old was dropped above
    }
}

// The messages of the last `heartbeats` that can be asked for, by topic and the newest first: no
// more than one IHAVE can name, all topics together.
PubSub::Offers PubSub::offers(int heartbeats) const {
    Offers recent;
    const std::size_t count = (std::min)(order_.size() - dropped_, kMaxIds);
    for (std::size_t i = 1; i <= count; ++i) {
        const MessageId& id = order_[order_.size() - i];
        const Message& message = messages_.at(id);
        if (std::cmp_greater_equal(heartbeat_ - message.heartbeat, heartbeats)) {
            break;
        }
        if (!message.bytes) {
            continue; // refused, or with its validator
        }
        if (const auto published = read_publish(ByteView(*message.bytes))) {
            recent[published->topic].push_back(id);
        }
    }
    return recent;
}

} // namespace librats
