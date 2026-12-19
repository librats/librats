#include <gtest/gtest.h>
#include "test_status.h"
#include "test_paths.h"

#include "librats/core/socket.h"
#include "librats/nat/stun.h"
#include "librats/node/node.h"
#include "librats/node/node_context.h"
#include "librats/node/reflexive_probe.h"
#include "librats/node/runtime.h"
#include "librats/node/tasks.h"
#include "test_address.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/timeout.hpp>

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <thread>

using namespace librats;
using namespace std::chrono_literals;

namespace async = degitx::async;

namespace {

const Address kServer = make_address("192.0.2.1", 3478);

/// A STUN answer to `request` saying it came from `seen`.
Bytes answer(const Bytes& request, const Address& seen) {
    const std::optional<StunMessage> asked = StunMessage::deserialize(request);
    StunMessage reply;
    reply.type = StunMessageType::BindingSuccessResponse;
    reply.transaction_id = asked->transaction_id;
    reply.add_xor_mapped_address(seen);
    return reply.serialize();
}

/// A probe whose datagrams go to `server`, which may answer by calling back.
struct Rig {
    std::unique_ptr<async::EventLoop> loop = async::EventLoop::create().value();
    std::function<void(const Bytes& request)> server;
    int sent = 0;
    ReflexiveProbe probe{[this](const Address& to, Bytes datagram) {
        EXPECT_EQ(to, kServer);
        ++sent;
        if (server) server(datagram);
        return true;
    }};

    Result<Address> ask(std::chrono::milliseconds timeout) {
        return async::sync_wait(*loop, async::with_timeout(probe.udp_endpoint(kServer), timeout));
    }
};

/// Asks the node it is part of where its datagram socket is seen.
class Asker final : public Subsystem {
public:
    explicit Asker(const Address& server) : server_(server) {}
    void attach(NodeContext& ctx) override {
        runtime_ = &ctx.runtime;
        service_ = ctx.services.get<ReflexiveAddressService>();
    }
    Status start() override {
        tasks_.emplace(runtime_->loop());
        tasks_->spawn([](Asker& self) -> async::Task<void> {
            self.seen.set_value(co_await async::with_timeout(
                self.service_->udp_endpoint(self.server_), 10s));
        }(*this));
        return {};
    }
    void stop() override { tasks_.reset(); }

    std::promise<Result<Address>> seen;

private:
    Address server_;
    Runtime* runtime_ = nullptr;
    ReflexiveAddressService* service_ = nullptr;
    std::optional<Tasks> tasks_;
};

} // namespace

TEST(ReflexiveProbe, LearnsWhereTheServerSeesTheSocket) {
    Rig rig;
    const Address seen = make_address("203.0.113.7", 51234);
    rig.server = [&](const Bytes& request) {
        rig.probe.on_datagram(answer(request, seen), kServer);
    };
    EXPECT_EQ(rig.ask(2s), seen);
    EXPECT_EQ(rig.sent, 1);
}

TEST(ReflexiveProbe, AsksAgainUntilAnswered) {
    Rig rig;
    const Address seen = make_address("203.0.113.7", 51234);
    rig.server = [&](const Bytes& request) {
        if (rig.sent < 3) return;  // the first two are lost
        rig.loop->post([&, reply = answer(request, seen)] { rig.probe.on_datagram(reply, kServer); });
    };
    EXPECT_EQ(rig.ask(10s), seen);
    EXPECT_EQ(rig.sent, 3);
}

TEST(ReflexiveProbe, TakesNoAnswerToAnotherRequestNorAnythingElse) {
    Rig rig;
    rig.server = [&](const Bytes&) {
        StunMessage other(StunMessageType::BindingRequest);  // another transaction id
        rig.probe.on_datagram(answer(other.serialize(), make_address("203.0.113.66", 1)), kServer);
        const Bytes junk(40, 0x21);
        rig.probe.on_datagram(junk, kServer);
        rig.probe.on_datagram(ByteView(junk.data(), 3), kServer);
    };
    EXPECT_EQ(rig.ask(700ms), Errc::timed_out);
    EXPECT_EQ(rig.sent, 2);  // at 0 and after kStunRepeat
}

TEST(ReflexiveProbe, WithoutASocketThereIsNoAnswer) {
    const auto loop = async::EventLoop::create().value();
    ReflexiveProbe probe([](const Address&, Bytes) { return false; });
    EXPECT_EQ(async::sync_wait(*loop, probe.udp_endpoint(kServer)), Errc::not_connected);
}

// A node asks a STUN server from its shared datagram socket: on loopback, with
// no NAT, the server sees it at its own listen port.
TEST(ReflexiveProbe, ANodeAsksFromItsSharedSocket) {
    ASSERT_TRUE(init_socket_library());
    socket_t server = create_udp_socket(0, "127.0.0.1", AddressFamily::IPv4);
    ASSERT_TRUE(is_valid_socket(server));
    const Address at = make_address("127.0.0.1", static_cast<uint16_t>(get_bound_port(server)));
    std::atomic<bool> running{true};
    std::thread serving([&] {
        while (running) {
            Address from;
            const Bytes request = receive_udp_data(server, 1500, from, 50);
            if (request.empty()) continue;
            const Bytes reply = answer(request, from);
            send_udp_data(server, reply, from, AddressFamily::IPv4);
        }
    });

    // An IPv4 socket, and the dual-stack one a node binds by default.
    for (const char* bind : {"127.0.0.1", ""}) {
        NodeConfig config;
        config.bind_address = bind;
        config.protocol = librats_test::test_protocol();
        Node node(config);
        auto asker = std::make_unique<Asker>(at);
        auto answered = asker->seen.get_future();
        node.add_subsystem(std::move(asker));
        ASSERT_OK(node.start());
        const Result<Address> seen = answered.get();
        ASSERT_OK(seen) << "bound to '" << bind << "'";
        EXPECT_EQ(*seen, make_address("127.0.0.1", node.listen_port()));
        node.stop();
    }
    running = false;
    serving.join();
    close_socket(server);
}
