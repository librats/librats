#pragma once

// A real node's network with a test in between: whether a peer has room, whether what is sent
// goes anywhere, and the events that are hard to bring about.
//
//     MeddledNetwork network;
//     auto& pubsub = node.add_subsystem(std::make_unique<Meddled<PubSub>>(network))->subsystem;
//     ...
//     network.rerouted(*node.peer(id));

#include "librats/node/node_context.h"
#include "librats/node/peer_network.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace librats::test {

// What the node's own network is, but for what the test changes.
class MeddledNetwork final : public PeerNetwork {
public:
    PeerNetwork* real = nullptr;
    std::atomic<bool> room{true};
    std::atomic<bool> swallows{false}; // all that is sent, at its leisure
    std::atomic<int> asked_for_room{0};
    std::atomic<int> sent{0};
    std::atomic<int> dialed{0};
    EventBus* events = nullptr; // the node's
    PeerEventHandler writable;
    PeerEventHandler rerouted;

    const PeerId& local_id() const override { return real->local_id(); }
    std::uint16_t listen_port() const override { return real->listen_port(); }
    const std::string& protocol() const override { return real->protocol(); }
    void connect(const Address& address) override {
        ++dialed;
        real->connect(address);
    }
    bool send(const PeerId& to, MessageType type, ByteView payload, SendOptions options) override {
        ++sent;
        if (swallows) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
            return true;
        }
        return real->send(to, type, payload, options) && room;
    }
    bool broadcast(MessageType type, ByteView payload, SendOptions options) override {
        return real->broadcast(type, payload, options);
    }
    std::vector<PeerId> connected_peers() const override { return real->connected_peers(); }
    std::vector<PeerInfo> peers() const override { return real->peers(); }
    void on(MessageType type, MessageHandler handler) override {
        real->on(type, std::move(handler));
    }
    void on_peer_connected(PeerEventHandler handler) override {
        real->on_peer_connected(std::move(handler));
    }
    void on_peer_disconnected(PeerDisconnectHandler handler) override {
        real->on_peer_disconnected(std::move(handler));
    }
    void on_dial_failed(DialFailedHandler handler) override {
        real->on_dial_failed(std::move(handler));
    }
    void on_peer_writable(PeerEventHandler handler) override { writable = std::move(handler); }
    void on_peer_rerouted(PeerEventHandler handler) override { rerouted = std::move(handler); }
    bool peer_writable(const PeerId& /*id*/) const override {
        ++const_cast<MeddledNetwork*>(this)->asked_for_room;
        return room;
    }
};

// A subsystem on such a network.
template <class S>
class Meddled final : public Subsystem {
public:
    template <class... Args>
    explicit Meddled(MeddledNetwork& network, Args&&... args)
        : subsystem(std::forward<Args>(args)...), network_(&network) {}
    void attach(NodeContext& ctx) override {
        network_->real = &ctx.network;
        network_->events = &ctx.events;
        NodeContext meddled{*network_, ctx.events, ctx.services, ctx.runtime};
        subsystem.attach(meddled);
    }
    Status start() override { return subsystem.start(); }
    void stop() override { subsystem.stop(); }

    S subsystem;

private:
    MeddledNetwork* network_;
};

} // namespace librats::test
