#pragma once

// PubSub: publish and subscribe by topic, over the GossipSub protocol.
//
//   auto* pubsub = node.add_subsystem(std::make_unique<PubSub>());
//   pubsub->subscribe("news", [](const PeerId& from, const std::string& topic, ByteView data) {
//       ...
//   });
//   pubsub->publish("news", ByteView(text));
//
// For each topic it subscribes to, a node keeps a mesh: a few of the topic's other subscribers
// (mesh_target), to which every message goes at once. They are taken in and let go with GRAFT and
// PRUNE. The other subscribers are told once a heartbeat which messages there were (IHAVE), and
// ask for those they missed (IWANT). To a topic it is not subscribed to, a node publishes through
// a few of the subscribers, the fanout; it carries nothing of such a topic for others.
//
// A message is known by who published it and a number of the publisher's, which is what keeps it
// from going round in circles. Messages are not signed: a peer that passes one on could have made
// it up. set_validator() is the place to check a signature of the application's own.
//
// The heartbeat runs on the node's control loop. Handlers and validators run on a network thread,
// several at once if the node has several, and must not block. One may still be running when
// unsubscribe() returns.
//
// Wire format (MessageType::Gossip payload). Integers are big-endian, and an id is the publisher's
// PeerId and its number: origin(32) seqno(u64).
//   PUBLISH     [0][id:40][topic_len:u16][topic][data]
//   SUBSCRIBE   [1][topic_len:u16][topic]
//   UNSUBSCRIBE [2][topic_len:u16][topic]
//   GRAFT       [3][topic_len:u16][topic]                      "have me in your mesh"
//   PRUNE       [4][topic_len:u16][topic]                      "drop me from your mesh"
//   IHAVE       [5][topic_len:u16][topic][count:u16][id:40]*   "these I have"
//   IWANT       [6][count:u16][id:40]*                         "send me these"

#include "librats/core/bytes.h"
#include "librats/node/peer_network.h"
#include "librats/node/tasks.h"
#include "librats/peer/peer.h"
#include "librats/peer/peer_id.h"
#include "librats/util/rats_export.h"

#include <degitx/core/random.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace librats {

class Runtime;

// What to do with a message that came in: deliver it and pass it on, or drop it.
enum class ValidationResult : std::uint8_t {
    Accept,
    Reject,
    Ignore
};

class RATS_API PubSub final : public Subsystem {
public:
    // `from` is who published the message, not the peer that passed it on.
    using Handler =
        std::function<void(const PeerId& from, const std::string& topic, ByteView data)>;
    using Validator = std::function<ValidationResult(const PeerId& from, const std::string& topic,
                                                     ByteView data)>;

    // The defaults are libp2p's.
    struct Config {
        int mesh_target = 6;   // peers in a topic's mesh
        int mesh_low = 4;      // with fewer, others are taken in
        int mesh_high = 12;    // with more, some are let go
        int fanout_size = 6;   // peers that a message to a topic of others goes to
        int gossip_factor = 6; // peers outside the mesh told of the messages at each heartbeat
        std::chrono::milliseconds fanout_ttl{60000}; // without a message to the topic
        std::chrono::milliseconds heartbeat_interval{1000};
        int history_length = 5; // heartbeats for which a message can be asked for
        int history_gossip = 3; // heartbeats at which peers are told of it
        std::size_t history_bytes = std::size_t{64} << 20U; // all messages that can be asked for
        // No message is taken twice as long as its id is remembered: for history_length heartbeats
        // in any case, and beyond that while there are no more than this many.
        std::size_t seen_limit = 8192;
    };

    // The longest topic there can be. subscribe() and publish() refuse a longer one, with an error
    // in the log.
    static constexpr std::size_t kMaxTopicSize = 0xFFFF;

    PubSub();
    explicit PubSub(Config config);
    ~PubSub() override;

    // All that follows: any thread, and before the node starts too. Only publish() does nothing
    // until then.

    // Calls `handler` with each message of `topic`, our own included. A second call for the same
    // topic replaces the handler.
    void subscribe(const std::string& topic, Handler handler);
    void unsubscribe(const std::string& topic);

    void publish(const std::string& topic, ByteView data);

    // Asks `validator` about each message that comes in for `topic`, before it is delivered or
    // passed on. "" stands for the topics that have none of their own. An empty validator takes
    // the last one back.
    void set_validator(const std::string& topic, Validator validator);

    bool is_subscribed(const std::string& topic) const;
    std::vector<std::string> subscribed_topics() const;
    // The connected peers known to be subscribed to a topic, and those of them in our mesh.
    std::vector<PeerId> peers_for_topic(const std::string& topic) const;
    std::vector<PeerId> mesh_peers(const std::string& topic) const;

    void attach(NodeContext& ctx) override;
    Status start() override;
    void stop() override;

private:
    using Clock = std::chrono::steady_clock;
    using MessageId = std::array<std::uint8_t, PeerId::kSize + 8>;
    using MessageBytes = std::shared_ptr<const Bytes>; // a whole PUBLISH
    using PeerSet = std::unordered_set<PeerId, PeerId::Hash>;
    using Outbox = std::vector<std::pair<PeerId, Bytes>>; // to be sent once mutex_ is free

    // Seeded with a secret: it is peers that choose the topics and the ids.
    struct SecretHash {
        using is_transparent = void;
        std::size_t operator()(std::string_view topic) const noexcept;
        std::size_t operator()(const MessageId& id) const noexcept;
    };
    template <class T>
    using ByTopic = std::unordered_map<std::string, T, SecretHash, std::equal_to<>>;

    struct Subscription {
        std::string topic;
        Handler handler;
    };
    struct Topic {
        std::shared_ptr<const Subscription> subscription; // null: we are not subscribed
        PeerSet subscribers;
        PeerSet mesh;                   // some of them, while we are subscribed
        PeerSet fanout;                 // some of them, while we are not
        Clock::time_point published_at; // by way of the fanout
    };
    struct Message {
        std::uint64_t heartbeat = 0; // when it came
        MessageBytes bytes;          // null: not there to be asked for
        bool dropped = false;        // nor will it be
    };
    using Offers = std::unordered_map<std::string_view, std::vector<MessageId>, SecretHash>;

    degitx::async::Task<void> beat(); // until cancelled
    void heartbeat();

    void on_connected(const PeerId& id);
    void on_rerouted(const PeerId& id);
    void on_disconnected(const PeerId& id);
    void on_message(const PeerId& from, ByteView payload);
    void on_publish(const PeerId& from, ByteView message);
    void on_subscribe(const PeerId& from, std::string_view topic);
    void on_unsubscribe(const PeerId& from, std::string_view topic);
    void on_graft(const PeerId& from, std::string_view topic);
    void on_prune(const PeerId& from, std::string_view topic);
    void on_ihave(const PeerId& from, std::string_view topic, const std::vector<MessageId>& ids);
    void on_iwant(const PeerId& from, const std::vector<MessageId>& ids);

    void send(const Outbox& out);
    void send(const std::vector<PeerId>& peers, ByteView message);

    // With mutex_ held.
    [[nodiscard]] Topic* find(std::string_view topic);
    [[nodiscard]] const Topic* find(std::string_view topic) const;
    bool add_subscriber(const PeerId& id, std::string_view name, Topic& topic);
    void drop_subscriber(const PeerId& id, std::string_view name, Topic& topic);
    void keep_mesh(std::string_view name, Topic& topic, Outbox& out);
    [[nodiscard]] std::vector<PeerId> pick(std::vector<PeerId> peers, int count);
    bool remember(const MessageId& id);
    void keep(const MessageId& id, MessageBytes message);
    void drop(Message& message);
    void forget_old();
    [[nodiscard]] Offers offers(int heartbeats) const;

    const Config config_;
    PeerNetwork* network_ = nullptr;
    Runtime* runtime_ = nullptr;
    // Our next message's. It begins anywhere, so as not to repeat those of an earlier run.
    std::atomic<std::uint64_t> seqno_;

    // All that follows. Not held in a call to the network or the application.
    mutable std::mutex mutex_;
    ByTopic<Topic> topics_; // that we or a connected peer are subscribed to
    ByTopic<std::shared_ptr<const Validator>> validators_;
    std::unordered_map<PeerId, std::size_t, PeerId::Hash> topic_bytes_; // a peer's topics take
    degitx::Xoshiro256PlusPlus random_;

    std::uint64_t heartbeat_ = 0;
    std::unordered_map<MessageId, Message, SecretHash> messages_;
    std::deque<MessageId> order_;   // of messages_, the oldest first
    std::size_t dropped_ = 0;       // so many of the oldest are dropped
    std::size_t message_bytes_ = 0; // of the others

    std::optional<Tasks> tasks_; // while running
};

} // namespace librats
