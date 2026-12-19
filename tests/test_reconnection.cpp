// ReconnectionService and its PeerBook.

#include "librats/core/socket.h"
#include "librats/node/host_events.h"
#include "librats/node/node.h"
#include "librats/node/node_context.h"
#include "librats/peer/peer_book.h"
#include "librats/subsystems/reconnection.h"

#include <degitx/sys/file.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "test_address.h"
#include "test_files.h"
#include "test_manual_loop.h"
#include "test_meddled_network.h"
#include "test_paths.h"
#include "test_status.h"

using namespace librats;
using namespace std::chrono_literals;

namespace {

template <typename Pred>
bool wait_for(Pred pred, std::chrono::milliseconds timeout = 15s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(2ms);
    }
    return pred();
}

NodeConfig listening_config() {
    NodeConfig c;
    c.bind_address = "127.0.0.1";
    c.security = NodeConfig::Security::Noise;
    c.protocol = librats_test::test_protocol();
    return c;
}
NodeConfig dialing_config() {
    NodeConfig c = listening_config();
    c.enable_listen = false;
    return c;
}

/// Dials over TCP alone.
///
/// A refused port answers a TCP connect with an immediate RST, so a dial to one
/// fails through the transport's own failure path inside a round trip. With the
/// datagram transport racing alongside, the same dial cannot fail that way:
/// nothing answers a Syn sent to a dead port, and a dial reports failure only
/// once every transport in the race has given up — so the verdict is held back
/// for the retransmissions, and a test written against the failure path would
/// silently end up measuring the timeout that covers for it instead.
NodeConfig tcp_dialing_config() {
    NodeConfig c = dialing_config();
    c.enable_udp = false;
    return c;
}

ReconnectionService::Config fast_reconnect() {
    ReconnectionService::Config c;
    c.tick = 100ms;
    c.base_backoff = 100ms;
    c.dial_timeout = 2s; // backstop for an in-flight dial; keeps give-up bounded if a
                         // failed-dial event is slow, while still > any loopback handshake
    return c;
}

} // namespace

namespace {
const PeerRecord* find_record(const std::vector<PeerRecord>& recs, const std::string& addr) {
    for (const auto& r : recs) {
        if (r.address.to_string() == addr) {
            return &r;
        }
    }
    return nullptr;
}
} // namespace

// The book round-trips addresses AND their metadata (incl. IPv6) through a file.
TEST(PeerBookTest, RoundTripWithMetadata) {
    const std::string path = "rats_test_book.txt";
    test::remove(path);
    {
        PeerBook book(path);
        book.note_connected(*Address::parse("127.0.0.1:4001"), PeerId{}, /*now=*/1000);
        book.note_connected(*Address::parse("127.0.0.1:4001"), PeerId{},
                            /*now=*/2000);                           // 2nd connect
        book.note_seen(*Address::parse("[::1]:5002"), /*now=*/1500); // IPv6, never connected
        ASSERT_OK(book.save());
    }
    PeerBook book(path);
    ASSERT_OK(book.load());
    EXPECT_EQ(book.size(), 2u);

    const auto recs = book.records();
    const PeerRecord* a = find_record(recs, "127.0.0.1:4001");
    ASSERT_NE(a, nullptr);
    EXPECT_EQ(a->connect_count, 2u);
    EXPECT_EQ(a->last_connected, 2000u);

    const PeerRecord* v6 = find_record(recs, "[::1]:5002");
    ASSERT_NE(v6, nullptr);            // IPv6 address survived the round-trip
    EXPECT_EQ(v6->last_connected, 0u); // seen but never connected
    test::remove(path);
}

namespace {
void write_text(const std::string& path, const std::string& text) {
    std::ofstream(path, std::ios::binary) << text;
}
} // namespace

// A book written before 1.6 (the same fields, pretty-printed) still loads, and one from before
// the metadata existed (ip and port only) too.
TEST(PeerBookTest, LoadsEarlierFiles) {
    const std::string path = "rats_test_book_old.json";
    const std::string id(64, 'a');
    write_text(path,
               "[\n  {\n    \"ip\": \"127.0.0.1\",\n    \"port\": 4001,\n    \"id\": \"" + id +
                   "\",\n    \"first_seen\": 1000,\n    \"last_seen\": 2000,\n"
                   "    \"last_connected\": 2000,\n    \"connect_count\": 2,\n"
                   "    \"fail_streak\": 1\n  },\n  {\"ip\": \"10.0.0.5\", \"port\": 5002}\n]\n");
    PeerBook book(path);
    ASSERT_OK(book.load());
    const auto recs = book.records();
    ASSERT_EQ(recs.size(), 2u);
    const PeerRecord* a = find_record(recs, "127.0.0.1:4001");
    ASSERT_NE(a, nullptr);
    EXPECT_EQ(a->id.to_hex(), id);
    EXPECT_EQ(a->first_seen, 1000u);
    EXPECT_EQ(a->last_seen, 2000u);
    EXPECT_EQ(a->last_connected, 2000u);
    EXPECT_EQ(a->connect_count, 2u);
    EXPECT_EQ(a->fail_streak, 1u);
    const PeerRecord* b = find_record(recs, "10.0.0.5:5002");
    ASSERT_NE(b, nullptr);
    EXPECT_TRUE(b->id.is_zero());
    EXPECT_EQ(b->connect_count, 0u);
    test::remove(path);
}

// Regression: a field of the wrong type threw out of load() (and out of the
// ReconnectionService constructor). Now that record alone is skipped.
TEST(PeerBookTest, UnusableRecordsAreSkipped) {
    const std::string path = "rats_test_book_types.json";
    write_text(path, R"([
        {"ip": "127.0.0.1", "port": "4001"},
        {"ip": "10.0.0.1", "port": 4002, "connect_count": -1},
        {"ip": "not an ip", "port": 4003},
        {"ip": "10.0.0.3", "port": 0},
        5,
        {"ip": "10.0.0.4", "port": 4004, "id": "zz", "unknown": [1]}
    ])");
    PeerBook book(path);
    ASSERT_OK(book.load());
    const auto recs = book.records();
    ASSERT_EQ(recs.size(), 1u);
    EXPECT_EQ(recs[0].address, *Address::parse("10.0.0.4:4004"));
    EXPECT_TRUE(recs[0].id.is_zero()); // an id that is not hex is dropped, not the record
    test::remove(path);
}

// A file that is not a JSON array is reported (saying where) and adds nothing; no file is fine.
TEST(PeerBookTest, MalformedFileIsReported) {
    const std::string path = "rats_test_book_bad.json";
    PeerBook book(path);
    test::remove(path);
    EXPECT_OK(book.load());

    write_text(path, "[{\"ip\": \"127.0.0.1\", \"port\": 4001}"); // truncated
    const Status truncated = book.load();
    EXPECT_EQ(truncated, Errc::parse_error);
    EXPECT_NE(truncated.error().message().find(path), std::string::npos)
        << truncated.error().message();
    EXPECT_NE(truncated.error().message().find("line 1"), std::string::npos)
        << truncated.error().message();

    write_text(path, "{\"peers\": []}");
    EXPECT_EQ(book.load(), Errc::parse_error);
    EXPECT_EQ(book.size(), 0u);
    test::remove(path);
}

// remove() takes an address back out of the book.
TEST(PeerBookTest, Remove) {
    const std::string path = "rats_test_book_remove.txt";
    test::remove(path);
    PeerBook book(path);
    book.note_seen(*Address::parse("127.0.0.1:4001"), 1);
    book.note_seen(*Address::parse("10.0.0.5:5002"), 1);
    EXPECT_TRUE(book.remove(*Address::parse("127.0.0.1:4001")));
    EXPECT_FALSE(book.remove(*Address::parse("127.0.0.1:4001"))); // already gone
    EXPECT_EQ(book.size(), 1u);
    test::remove(path);
}

// best() ranks ever-connected peers first, most-recently-connected ahead of older.
TEST(PeerBookTest, BestRanking) {
    PeerBook book(""); // memory only (empty path → save/load no-op)
    book.note_seen(*Address::parse("10.0.0.1:1"), 100);                // never connected
    book.note_connected(*Address::parse("10.0.0.2:2"), PeerId{}, 200); // connected, older
    book.note_connected(*Address::parse("10.0.0.3:3"), PeerId{}, 300); // connected, newest

    const auto top = book.best(/*n=*/3, /*now=*/300, /*max_age=*/0);
    ASSERT_EQ(top.size(), 3u);
    EXPECT_EQ(top[0].to_string(), "10.0.0.3:3"); // most recently connected
    EXPECT_EQ(top[1].to_string(), "10.0.0.2:2"); // connected, older
    EXPECT_EQ(top[2].to_string(), "10.0.0.1:1"); // never connected → last
}

// prune() drops stale records (by age) and caps the total size, keeping the best.
TEST(PeerBookTest, PruneByAgeAndSize) {
    PeerBook book("");
    book.note_connected(*Address::parse("10.0.0.1:1"), PeerId{}, /*now=*/1000); // fresh
    book.note_connected(*Address::parse("10.0.0.2:2"), PeerId{}, /*now=*/10);   // ancient

    // now=1000, max_age=100 → the ancient one (last_seen=10) is stale.
    EXPECT_EQ(book.prune(/*now=*/1000, /*max_age=*/100, /*max_size=*/0), 1u);
    EXPECT_EQ(book.size(), 1u);

    // Add two more, then cap to 1: only the single best survives.
    book.note_connected(*Address::parse("10.0.0.3:3"), PeerId{}, 1000);
    book.note_seen(*Address::parse("10.0.0.4:4"), 1000);
    EXPECT_GE(book.prune(/*now=*/1000, /*max_age=*/0, /*max_size=*/1), 2u);
    EXPECT_EQ(book.size(), 1u);
}

// After a connection drops, the service re-dials the target and reconnects.
TEST(ReconnectionServiceTest, ReestablishesAfterDrop) {
    Node server(listening_config());
    Node client(dialing_config());

    auto reconnect = std::make_unique<ReconnectionService>(fast_reconnect());
    ReconnectionService* svc = reconnect.get();
    client.add_subsystem(std::move(reconnect));

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    svc->add(*Address::parse("127.0.0.1:" + std::to_string(server.listen_port())));
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; })) << "initial connect failed";

    // Force a drop from the client side.
    auto peer = client.peer(server.local_id());
    ASSERT_TRUE(peer.has_value());
    peer->disconnect();
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 0; })) << "did not drop";

    // The reconnection service should bring it back (server is still up).
    EXPECT_TRUE(wait_for([&] { return client.peer_count() == 1; })) << "did not reconnect";

    client.stop();
    server.stop();
}

// A peer can be connected over a link we did NOT initiate: here the other node
// dials us, so from our side it is an inbound link and the on_peer_connected event
// carries no dial address for it. The service must still recognise that peer as
// connected — via the live-peer snapshot — and must NOT keep re-dialing it. With
// the old flag-only logic this churned endless duplicate connections and, with
// max_attempts set, eventually reaped the target while the peer was still up.
TEST(ReconnectionServiceTest, DoesNotRedialPeerConnectedOverInboundLink) {
    Node us(listening_config());
    Node them(listening_config());

    auto cfg = fast_reconnect();
    cfg.max_attempts = 2;  // with the bug the churn would burn through these and
    cfg.dial_timeout = 1s; // give up within ~max_attempts * dial_timeout
    auto reconnect = std::make_unique<ReconnectionService>(cfg);
    ReconnectionService* svc = reconnect.get();
    us.add_subsystem(std::move(reconnect));

    ASSERT_OK(us.start());
    ASSERT_OK(them.start());

    // They dial us → inbound from our point of view, a route we never initiated.
    const Address us_addr = *Address::parse("127.0.0.1:" + std::to_string(us.listen_port()));
    them.connect(us_addr);
    ASSERT_TRUE(wait_for([&] { return us.peer_count() == 1; })) << "inbound connect failed";

    // Ask the service to keep that same peer connected, by its dialable address.
    const Address them_addr = *Address::parse("127.0.0.1:" + std::to_string(them.listen_port()));
    svc->add(them_addr);
    ASSERT_EQ(svc->target_count(), 1u);

    // Long enough that the buggy churn would have given up and dropped the target.
    std::this_thread::sleep_for(3s);

    EXPECT_EQ(svc->target_count(), 1u) << "target reaped despite the peer being connected";
    EXPECT_EQ(us.peer_count(), 1u) << "peer count disturbed by redundant dialing";

    us.stop();
    them.stop();
}

// A peer that connects and then drops again BEFORE the reconnection loop's periodic
// tick can ever sample it as live must still be re-dialed promptly. The dial's
// in-flight flag is cleared on the connect event (the success-side mirror of the
// failed-dial signal); without that it stays armed until dial_timeout, stalling the
// redial for seconds even though the address is plainly reachable.
TEST(ReconnectionServiceTest, RedialsPromptlyAfterDropBetweenTicks) {
    Node server(listening_config());
    Node client(dialing_config());

    ReconnectionService::Config cfg;
    cfg.base_backoff = 50ms;
    cfg.tick = 500ms;      // > any loopback connect→drop, so the loop never samples this
                           //   peer as live and only on_connected can clear the dial flag.
    cfg.dial_timeout = 5s; //   The buggy in-flight stall lasts this long — well past the 2s
                           //   assertion below, so a regression stays unambiguous.
    auto reconnect = std::make_unique<ReconnectionService>(cfg);
    ReconnectionService* svc = reconnect.get();
    client.add_subsystem(std::move(reconnect));

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    svc->add(*Address::parse("127.0.0.1:" + std::to_string(server.listen_port())));
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; })) << "initial connect failed";

    // Drop it at once — within the (wide) tick, so the loop never samples this peer
    // as live. Only the on_connected event could have cleared the dial's in-flight
    // flag; if it didn't, the redial is stuck until dial_timeout (5s) expires it.
    auto peer = client.peer(server.local_id());
    ASSERT_TRUE(peer.has_value());
    peer->disconnect();
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 0; })) << "did not drop";

    // Correct code re-dials within a tick (~500ms); the buggy stall lasts dial_timeout (5s).
    EXPECT_TRUE(wait_for([&] { return client.peer_count() == 1; }, 2s))
        << "did not reconnect promptly after a drop between ticks";

    client.stop();
    server.stop();
}

// remove() stops the service re-dialing an address after a drop.
TEST(ReconnectionServiceTest, RemoveStopsReconnect) {
    Node server(listening_config());
    Node client(dialing_config());

    // persist_discovered is deliberately OFF here. A peer becomes visible in the
    // node's peer table (peer_count()) BEFORE the on_peer_connected callbacks run,
    // so the wait below can return while this subsystem's on_connected is still
    // pending on the reactor thread. With auto-persist on, that late event legally
    // re-learns the address we just removed (documented in reconnection.h) and the
    // target comes back — a race, not the behaviour under test. Off, remove() is
    // the only thing that decides whether the address stays a target.
    auto cfg = fast_reconnect();
    cfg.persist_discovered = false;
    auto reconnect = std::make_unique<ReconnectionService>(cfg);
    ReconnectionService* svc = reconnect.get();
    client.add_subsystem(std::move(reconnect));

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    const Address addr = *Address::parse("127.0.0.1:" + std::to_string(server.listen_port()));
    svc->add(addr);
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; })) << "initial connect failed";

    // Stop reconnecting, then drop the live connection.
    svc->remove(addr);
    EXPECT_EQ(svc->target_count(), 0u);
    auto peer = client.peer(server.local_id());
    ASSERT_TRUE(peer.has_value());
    peer->disconnect();
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 0; })) << "did not drop";

    // It must stay down: no target means no re-dial (give it several ticks).
    std::this_thread::sleep_for(800ms);
    EXPECT_EQ(client.peer_count(), 0u) << "reconnected despite remove()";

    client.stop();
    server.stop();
}

// With max_attempts set, a target that never connects is given up on and dropped.
// Attempts are counted from *reported* dial failures, and the target is dropped
// once they run out. TCP only, so a refused port takes exactly that path: see
// GivesUpWhenDialsHangPastTheTimeout for the case where no failure is reported
// at all, which is a different mechanism and needs its own test.
TEST(ReconnectionServiceTest, GivesUpAfterMaxAttempts) {
    Node client(tcp_dialing_config());

    auto cfg = fast_reconnect();
    cfg.max_attempts = 3;
    auto reconnect = std::make_unique<ReconnectionService>(cfg);
    ReconnectionService* svc = reconnect.get();
    client.add_subsystem(std::move(reconnect));
    ASSERT_OK(client.start());

    // Nothing is listening here, so every dial fails and the target never connects.
    svc->add(*Address::parse("127.0.0.1:1"));
    EXPECT_EQ(svc->target_count(), 1u);

    EXPECT_TRUE(wait_for([&] { return svc->target_count() == 0; }, 10s))
        << "service did not give up after max_attempts";

    client.stop();
}

// The other way a target runs out of attempts: a dial that neither connects nor
// reports a failure. Nothing answers a datagram sent to a dead port — the port
// unreachable the kernel gets back is never read from the error queue — so the
// dial hangs until the transport's own give-up, far past dial_timeout. That
// timeout is what has to end the attempt, and it is the only thing standing
// between a stalled dial and a target that is retried forever.
//
// Worth its own test precisely because it covers for the path above: were
// reported failures to stop arriving entirely, this backstop would carry
// GivesUpAfterMaxAttempts to a pass and the loss would go unnoticed.
TEST(ReconnectionServiceTest, GivesUpWhenDialsHangPastTheTimeout) {
    NodeConfig client_cfg = dialing_config();
    client_cfg.enable_tcp = false; // datagrams alone: nothing will answer, nothing will refuse
    Node client(client_cfg);

    auto cfg = fast_reconnect();
    cfg.max_attempts = 2;
    cfg.dial_timeout = 300ms; // comfortably under the transport's own give-up
    auto reconnect = std::make_unique<ReconnectionService>(cfg);
    ReconnectionService* svc = reconnect.get();
    client.add_subsystem(std::move(reconnect));
    ASSERT_OK(client.start());

    svc->add(*Address::parse("127.0.0.1:1"));
    EXPECT_EQ(svc->target_count(), 1u);

    EXPECT_TRUE(wait_for([&] { return svc->target_count() == 0; }, 10s))
        << "service kept a target whose dials never reported a failure";

    client.stop();
}

// Outbound peers are auto-remembered (persist_discovered) and survive a restart
// of the dialing node via the on-disk store.
TEST(ReconnectionServiceTest, PersistsDiscoveredAcrossRestart) {
    const std::string store_path = "rats_test_reconnect_store.txt";
    test::remove(store_path);

    Node server(listening_config());
    ASSERT_OK(server.start());
    const std::string server_addr = "127.0.0.1:" + std::to_string(server.listen_port());

    // First run: client dials the server; the service should remember it.
    {
        Node client(dialing_config());
        auto cfg = fast_reconnect();
        cfg.store_path = store_path;
        auto reconnect = std::make_unique<ReconnectionService>(cfg);
        ReconnectionService* svc = reconnect.get();
        client.add_subsystem(std::move(reconnect));
        ASSERT_OK(client.start());
        svc->add(*Address::parse(server_addr));
        ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; }));
        client.stop();
    }

    // The book now records the server address as a peer we connected to.
    PeerBook book(store_path);
    ASSERT_OK(book.load());
    EXPECT_GE(book.size(), 1u);
    const auto all = book.all();
    EXPECT_NE(std::find(all.begin(), all.end(), *Address::parse(server_addr)), all.end());
    const auto recs = book.records();
    const PeerRecord* rec = find_record(recs, server_addr);
    ASSERT_NE(rec, nullptr);
    EXPECT_GT(rec->last_connected, 0u); // recorded as actually connected
    EXPECT_GE(rec->connect_count, 1u);

    // Second run: a fresh client with the same store reconnects with no explicit add().
    {
        Node client(dialing_config());
        auto cfg = fast_reconnect();
        cfg.store_path = store_path;
        client.add_subsystem(std::make_unique<ReconnectionService>(cfg));
        ASSERT_OK(client.start());
        EXPECT_TRUE(wait_for([&] { return client.peer_count() == 1; }))
            << "did not reconnect from store";
        client.stop();
    }

    server.stop();
    test::remove(store_path);
}

// known_peers() exposes the book as a passive reserve pool, ranking a peer we
// actually connected to at the top.
TEST(ReconnectionServiceTest, KnownPeersExposesBookPool) {
    const std::string store_path = "rats_test_known_pool.txt";
    test::remove(store_path);

    Node server(listening_config());
    ASSERT_OK(server.start());
    const Address server_addr =
        *Address::parse("127.0.0.1:" + std::to_string(server.listen_port()));

    Node client(dialing_config());
    auto cfg = fast_reconnect();
    cfg.store_path = store_path;
    auto reconnect = std::make_unique<ReconnectionService>(cfg);
    ReconnectionService* svc = reconnect.get();
    client.add_subsystem(std::move(reconnect));
    ASSERT_OK(client.start());

    EXPECT_TRUE(svc->known_peers(10).empty()); // nothing known yet
    svc->add(server_addr);
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; }));

    const auto pool = svc->known_peers(10);
    ASSERT_FALSE(pool.empty());
    EXPECT_EQ(pool[0].to_string(), server_addr.to_string()); // the connected peer ranks top

    client.stop();
    server.stop();
    test::remove(store_path);
}

// ── Lost peers ──────────────────────────────────────────────────────────────

namespace {

/// A path between two nodes on loopback that can go dead: what comes to its
/// port goes on to `to` from a socket of its own, and what comes back there
/// goes to whoever last sent to its port. While `dead`, nothing passes either
/// way — the network gone, with neither end told.
class UdpPath {
public:
    explicit UdpPath(uint16_t to)
        : to_(*Address::parse("127.0.0.1:" + std::to_string(to))),
          front_(create_udp_socket(0, "127.0.0.1", AddressFamily::IPv4, UdpPortMode::Exclusive)),
          back_(create_udp_socket(0, "127.0.0.1", AddressFamily::IPv4, UdpPortMode::Exclusive)),
          thread_([this] { run(); }) {}
    ~UdpPath() {
        running_ = false;
        thread_.join();
        close_socket(front_);
        close_socket(back_);
    }

    Address address() const {
        return *Address::parse("127.0.0.1:" + std::to_string(get_bound_port(front_)));
    }

    std::atomic<bool> dead{false};

private:
    void run() {
        Address client;
        while (running_) {
            bool moved = false;
            Address from;
            std::vector<uint8_t> out = receive_udp_data(front_, 65536, from, 0);
            if (!out.empty()) {
                moved = true;
                client = from;
                if (!dead) {
                    send_udp_data(back_, out, to_, AddressFamily::IPv4);
                }
            }
            std::vector<uint8_t> in = receive_udp_data(back_, 65536, from, 0);
            if (!in.empty()) {
                moved = true;
                if (!dead && client.port != 0) {
                    send_udp_data(front_, in, client, AddressFamily::IPv4);
                }
            }
            if (!moved) {
                std::this_thread::sleep_for(1ms);
            }
        }
    }

    const Address to_;
    const socket_t front_;
    const socket_t back_;
    std::atomic<bool> running_{true};
    std::thread thread_;
};

/// Nodes that find a quiet peer lost within a fraction of a second.
NodeConfig quick_to_lose() {
    NodeConfig c = listening_config();
    c.enable_tcp = false; // the path carries datagrams only
    c.udp_idle_timeout = 600ms;
    return c;
}

ReconnectionService::Config redialing_the_lost(std::chrono::milliseconds lost_for) {
    ReconnectionService::Config c = fast_reconnect();
    c.persist_discovered = false; // only the lost are dialed
    c.lost_for = lost_for;
    return c;
}

} // namespace

// A link that goes quiet past the idle deadline was ended by neither side: its
// peer is dialed again at the address it said it listens at, and is back.
TEST(ReconnectionServiceTest, DialsALostPeerAgainUntilItIsBack) {
    Node us(quick_to_lose());
    Node them(quick_to_lose());
    auto reconnect = std::make_unique<ReconnectionService>(redialing_the_lost(60s));
    ReconnectionService* svc = reconnect.get();
    us.add_subsystem(std::move(reconnect));
    std::atomic<int> lost{0};
    us.on_peer_disconnected([&](const PeerId&, CloseReason reason) {
        if (ReconnectionService::lost(reason)) {
            ++lost;
        }
    });
    ASSERT_OK(us.start());
    ASSERT_OK(them.start());

    UdpPath path(them.listen_port());
    us.connect(path.address());
    ASSERT_TRUE(wait_for([&] { return us.peer_count() == 1; })) << "no connection through the path";
    std::this_thread::sleep_for(200ms); // identify: where they listen

    path.dead = true;
    ASSERT_TRUE(wait_for([&] { return lost > 0; }, 5s)) << "the quiet link was not found lost";
    EXPECT_TRUE(wait_for([&] { return us.peer_count() == 1 && svc->lost_peers().empty(); }))
        << "the lost peer was not dialed again";
    EXPECT_EQ(svc->target_count(), 0u) << "its dials are done with";

    us.stop();
    them.stop();
}

// A lost peer that does not come back is given up on after lost_for, and told.
TEST(ReconnectionServiceTest, GivesUpOnALostPeerNotBackInTime) {
    Node us(quick_to_lose());
    auto them = std::make_unique<Node>(quick_to_lose());
    auto reconnect = std::make_unique<ReconnectionService>(redialing_the_lost(1500ms));
    ReconnectionService* svc = reconnect.get();
    std::atomic<int> given_up{0};
    svc->on_given_up([&](const PeerId& id) {
        if (id == them->local_id()) {
            ++given_up;
        }
    });
    us.add_subsystem(std::move(reconnect));
    ASSERT_OK(us.start());
    ASSERT_OK(them->start());

    UdpPath path(them->listen_port());
    us.connect(path.address());
    ASSERT_TRUE(wait_for([&] { return us.peer_count() == 1; }));
    std::this_thread::sleep_for(200ms);

    // Gone while the network is down: its goodbye never arrives.
    path.dead = true;
    them->stop();
    ASSERT_TRUE(wait_for([&] { return svc->lost_peers().size() == 1; }, 5s));
    EXPECT_GT(svc->target_count(), 0u) << "dialed at where it was";
    EXPECT_TRUE(wait_for([&] { return given_up == 1; }, 5s));
    EXPECT_TRUE(svc->lost_peers().empty());
    EXPECT_EQ(svc->target_count(), 0u);

    us.stop();
}

// A peer that leaves says so: it is not lost, and not dialed again.
TEST(ReconnectionServiceTest, APeerThatLeavesIsNotDialedAgain) {
    Node us(quick_to_lose());
    auto them = std::make_unique<Node>(quick_to_lose());
    auto reconnect = std::make_unique<ReconnectionService>(redialing_the_lost(10s));
    ReconnectionService* svc = reconnect.get();
    us.add_subsystem(std::move(reconnect));
    std::atomic<int> closed{-1};
    us.on_peer_disconnected(
        [&](const PeerId&, CloseReason reason) { closed = static_cast<int>(reason); });
    ASSERT_OK(us.start());
    ASSERT_OK(them->start());

    us.connect(*Address::parse("127.0.0.1:" + std::to_string(them->listen_port())));
    ASSERT_TRUE(wait_for([&] { return us.peer_count() == 1; }));
    them->stop();
    // The table drops the peer before the disconnect callbacks run: wait for the
    // callback itself, not for peer_count().
    ASSERT_TRUE(wait_for([&] { return closed != -1; }, 5s));
    EXPECT_EQ(closed, static_cast<int>(CloseReason::PeerClosed)) << "a stopping node says goodbye";
    EXPECT_EQ(us.peer_count(), 0u);
    std::this_thread::sleep_for(300ms);
    EXPECT_TRUE(svc->lost_peers().empty());
    EXPECT_EQ(svc->target_count(), 0u);

    us.stop();
}

// ── When it looks, and what it remembers ────────────────────────────────────

// Neither a new target nor a dropped one waits for the next tick.
TEST(ReconnectionServiceTest, DialsAtOnceWhatIsAddedOrDropped) {
    Node server(listening_config());
    Node client(dialing_config());
    ReconnectionService::Config config = fast_reconnect();
    config.tick = 1h;
    auto* service = client.add_subsystem(std::make_unique<ReconnectionService>(config));
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    std::this_thread::sleep_for(100ms);
    service->add(Address{*IpAddress::parse("127.0.0.1"), server.listen_port()});
    ASSERT_TRUE(wait_for([&] { return client.peer(server.local_id()).has_value(); }, 3s));
    std::this_thread::sleep_for(200ms);
    client.peer(server.local_id())->disconnect();
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 0; }, 3s));
    EXPECT_TRUE(wait_for([&] { return client.peer_count() == 1; }, 3s));
    client.stop();
    server.stop();
}

// Not only when it is loaded.
TEST(ReconnectionServiceTest, TheBookIsKeptWithinItsLimit) {
    const std::string path = librats_test::scratch_name("book.json");
    test::remove(path);
    ReconnectionService::Config config;
    config.store_path = path;
    config.archive_max = 3;
    {
        ReconnectionService service(config);
        for (uint16_t port = 1; port <= 10; ++port) {
            service.add(Address{*IpAddress::parse("127.0.0.1"), port});
        }
    }
    PeerBook book(path);
    ASSERT_OK(book.load());
    EXPECT_EQ(book.size(), 3u);
    test::remove(path);
}

// A peer met when there are targets enough is remembered all the same.
TEST(ReconnectionServiceTest, TheBookHasThoseBeyondTheTargets) {
    Node server(listening_config());
    Node client(dialing_config());
    ReconnectionService::Config config = fast_reconnect();
    config.store_path = librats_test::scratch_name("book.json");
    config.max_targets = 1;
    test::remove(config.store_path);
    auto* service = client.add_subsystem(std::make_unique<ReconnectionService>(config));
    service->add(*Address::parse("127.0.0.1:1"));
    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    const Address address{*IpAddress::parse("127.0.0.1"), server.listen_port()};
    client.connect(address);
    EXPECT_TRUE(wait_for(
        [&] {
            const auto known = service->known_peers(1);
            return known.size() == 1 && known[0] == address;
        },
        3s));
    EXPECT_EQ(service->target_count(), 1u);
    client.stop();
    server.stop();
    test::remove(config.store_path);
}

// Given up on, the peer's own addresses go; what the application asked for stays.
TEST(ReconnectionServiceTest, AnAddressAddedWhileItsPeerIsLostIsKept) {
    Node us(quick_to_lose());
    Node them(quick_to_lose());
    auto* service =
        us.add_subsystem(std::make_unique<ReconnectionService>(redialing_the_lost(1500ms)));
    std::atomic<int> given_up{0};
    service->on_given_up([&](const PeerId&) { ++given_up; });
    ASSERT_OK(us.start());
    ASSERT_OK(them.start());
    UdpPath path(them.listen_port());
    us.connect(path.address());
    ASSERT_TRUE(wait_for([&] { return us.peer_count() == 1; }));
    std::this_thread::sleep_for(200ms);
    path.dead = true;
    them.stop();
    ASSERT_TRUE(wait_for([&] { return service->lost_peers().size() == 1; }, 5s));
    service->add(path.address());
    ASSERT_TRUE(wait_for([&] { return given_up == 1; }, 5s));
    EXPECT_EQ(service->target_count(), 1u);
    us.stop();
}

// ── By a clock set by hand ──────────────────────────────────────────────────

namespace {

// The part of a node that the service looks at, with every dial written down.
class FakeNetwork final : public PeerNetwork {
public:
    const PeerId& local_id() const override { return id_; }
    uint16_t listen_port() const override { return 4001; }
    const std::string& protocol() const override { return protocol_; }
    void connect(const Address& address) override {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            dialed_.push_back(address);
        }
        if (refuses) {
            dial_failed(address);
        }
    }
    bool send(const PeerId&, MessageType, ByteView, SendOptions) override { return false; }
    bool broadcast(MessageType, ByteView, SendOptions) override { return false; }
    std::vector<PeerId> connected_peers() const override { return {}; }
    std::vector<PeerInfo> peers() const override {
        const std::lock_guard<std::mutex> lock(mutex_);
        return peers_;
    }
    void on(MessageType, MessageHandler) override {}
    void on_peer_connected(PeerEventHandler) override {}
    void on_peer_disconnected(PeerDisconnectHandler handler) override {
        disconnected = std::move(handler);
    }
    void on_dial_failed(DialFailedHandler handler) override { dial_failed = std::move(handler); }

    std::vector<Address> dialed() {
        const std::lock_guard<std::mutex> lock(mutex_);
        return std::exchange(dialed_, {});
    }
    // One peer, at this address; or none.
    void connected_at(std::optional<Address> address) {
        const std::lock_guard<std::mutex> lock(mutex_);
        peers_.clear();
        if (address) {
            PeerInfo info;
            info.addresses = {make_address("10.9.9.9", 9), *address};
            peers_.push_back(info);
        }
    }

    std::atomic<bool> refuses{true};
    PeerDisconnectHandler disconnected;
    DialFailedHandler dial_failed;

private:
    mutable std::mutex mutex_;
    std::vector<Address> dialed_;
    std::vector<PeerInfo> peers_;
    PeerId id_;
    std::string protocol_ = "test/1";
};

class ReconnectionScheduleTest : public ::testing::Test {
protected:
    ~ReconnectionScheduleTest() override { stop(); }

    void start(ReconnectionService::Config config = {}) {
        service_ = std::make_unique<ReconnectionService>(std::move(config));
        ASSERT_OK(loop_.start());
        service_->attach(context_);
        ASSERT_OK(service_->start());
        loop_.settle();
    }
    void stop() {
        if (service_) {
            service_->stop();
            service_.reset();
        }
    }
    // The seconds from now at which `address` is dialed.
    std::vector<int> dials(const Address& address, int seconds) {
        std::vector<int> at;
        for (int second = 0; second < seconds; ++second) {
            for (int part = 0; part < 10; ++part) {
                loop_.advance(100ms);
                for (const Address& dialed : network_.dialed()) {
                    if (dialed == address) {
                        at.push_back(second);
                    }
                }
            }
        }
        return at;
    }

    test::ManualLoop loop_;
    FakeNetwork network_;
    EventBus events_;
    ServiceRegistry services_;
    NodeContext context_{network_, events_, services_, loop_.runtime};
    std::unique_ptr<ReconnectionService> service_;
    const Address address_ = make_address("10.0.0.1", 4001);
};
using Seconds = std::vector<int>;

} // namespace

TEST_F(ReconnectionScheduleTest, DialsLessAndLessOften) {
    ReconnectionService::Config config;
    config.max_backoff = 5s;
    start(config);
    service_->add(address_);
    // Looking once a second, it is up to a second late: 1, 2, 4, 5, 5 and 5 seconds apart.
    const Seconds at = dials(address_, 30);
    ASSERT_GE(at.size(), 6u);
    EXPECT_EQ(at[0], 0);
    const int wanted[] = {1, 2, 4, 5, 5};
    for (size_t i = 0; i < 5; ++i) {
        EXPECT_GE(at[i + 1] - at[i], wanted[i]) << i;
        EXPECT_LE(at[i + 1] - at[i], wanted[i] + 1) << i;
    }
}

TEST_F(ReconnectionScheduleTest, WaitsForADialNothingIsHeardOf) {
    network_.refuses = false;
    start();
    service_->add(address_);
    const Seconds at = dials(address_, 20);
    ASSERT_EQ(at.size(), 2u);
    EXPECT_GE(at[1], 15);
    network_.dial_failed(address_);
    EXPECT_LE(dials(address_, 20).at(0), 2) << "known to have failed, it need not wait";
}

// Connected at any of its addresses, whoever dialed.
TEST_F(ReconnectionScheduleTest, LeavesAConnectedPeerAlone) {
    network_.connected_at(address_);
    start();
    service_->add(address_);
    EXPECT_EQ(dials(address_, 20), Seconds{});
    network_.connected_at(std::nullopt);
    network_.disconnected(PeerId{}, CloseReason::PeerClosed);
    EXPECT_EQ(dials(address_, 2).at(0), 0);
}

// One that accepts every dial only to close: as often as one that fails for the first time.
TEST_F(ReconnectionScheduleTest, APeerThatClosesAtOnceIsNotDialedWithoutEnd) {
    ReconnectionService::Config config;
    config.tick = 50ms;
    start(config);
    service_->add(address_);
    int dialed = 0;
    for (int ms = 0; ms < 10000; ms += 20) {
        loop_.advance(20ms);
        if (!network_.dialed().empty()) {
            ++dialed;
            network_.connected_at(address_);
            loop_.advance(100ms); // it looks meanwhile
            ms += 100;
            network_.connected_at(std::nullopt);
            network_.disconnected(PeerId{}, CloseReason::PeerClosed);
        }
    }
    EXPECT_GE(dialed, 8);
    EXPECT_LE(dialed, 10);
}

TEST_F(ReconnectionScheduleTest, SuccessClearsTheFailuresBefore) {
    ReconnectionService::Config config;
    config.max_attempts = 3;
    start(config);
    service_->add(address_);
    EXPECT_EQ(dials(address_, 4).size(), 3u);
    network_.connected_at(address_);
    EXPECT_EQ(dials(address_, 4), Seconds{});
    EXPECT_EQ(service_->target_count(), 1u);
    network_.connected_at(std::nullopt);
    EXPECT_EQ(dials(address_, 30).size(), 3u);
    EXPECT_EQ(service_->target_count(), 0u) << "given up on";
}

TEST_F(ReconnectionScheduleTest, ARemovedAddressIsDialedNoMore) {
    start();
    service_->add(address_);
    EXPECT_FALSE(dials(address_, 1).empty());
    service_->remove(address_);
    EXPECT_EQ(dials(address_, 20), Seconds{});
}

// ── The peer book ───────────────────────────────────────────────────────────

namespace {

class ReconnectionBookTest : public ReconnectionScheduleTest {
protected:
    ReconnectionBookTest() { test::remove(path_); }
    ~ReconnectionBookTest() override {
        stop();
        test::remove(path_);
    }

    ReconnectionService::Config config() const {
        ReconnectionService::Config config;
        config.store_path = path_;
        return config;
    }
    std::vector<PeerRecord> saved() const {
        PeerBook book(path_);
        EXPECT_OK(book.load());
        return book.records();
    }

    const std::string path_ = librats_test::scratch_name("book.json");
};

uint64_t unix_seconds() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count());
}

} // namespace

// Not only at the end: a node may be killed. And not for each change on its own.
TEST_F(ReconnectionBookTest, IsSavedWhileTheNodeRuns) {
    start(config());
    service_->add(address_);
    ASSERT_TRUE(wait_for([&] { return saved().size() == 1; }));
    std::this_thread::sleep_for(50ms); // until the task is back from the pool
    loop_.settle();
    service_->add(make_address("10.0.0.2", 4001));
    service_->add(make_address("10.0.0.3", 4001));
    loop_.advance(500ms);
    std::this_thread::sleep_for(100ms);
    EXPECT_EQ(saved().size(), 1u);
    loop_.advance(5s);
    EXPECT_TRUE(wait_for([&] { return saved().size() == 3; }));
}

TEST_F(ReconnectionBookTest, WhatIsAddedBeforeTheStartIsSavedToo) {
    {
        ReconnectionService service(config());
        service.add(make_address("10.0.0.2", 4001));
    }
    EXPECT_EQ(saved().size(), 1u) << "also without a node";
    start(config());
    EXPECT_EQ(service_->target_count(), 1u);
    stop();
    EXPECT_EQ(saved().size(), 1u);
}

// A peer connected for a month was seen today.
TEST_F(ReconnectionBookTest, AConnectedPeerIsSeen) {
    {
        PeerBook book(path_);
        book.note_connected(address_, PeerId{}, unix_seconds() - 1000);
        ASSERT_OK(book.save());
    }
    network_.connected_at(address_);
    start(config());
    service_->add(make_address("10.0.0.2", 4001));
    stop();
    for (const PeerRecord& record : saved()) {
        EXPECT_GE(record.last_seen, unix_seconds() - 100) << record.address.to_string();
    }
}

TEST_F(ReconnectionBookTest, AFileThatIsNoBookGivesWayToOne) {
    write_text(path_, "[{\"ip\": \"127.0.0.1\", ");
    start(config());
    service_->add(address_);
    stop();
    EXPECT_EQ(saved().size(), 1u);
}

// It may be the book after all.
TEST_F(ReconnectionBookTest, AFileThatCannotBeReadIsLeftAsItIs) {
    {
        PeerBook book(path_);
        book.note_seen(address_, unix_seconds());
        ASSERT_OK(book.save());
    }
    {
        const test::Unreadable locked(path_);
        if (PeerBook(path_).load()) {
            GTEST_SKIP() << "this user reads everything";
        }
        service_ = std::make_unique<ReconnectionService>(config());
    }
    service_->add(make_address("10.0.0.2", 4001));
    EXPECT_EQ(service_->known_peers(5).size(), 1u);
    service_.reset();
    ASSERT_EQ(saved().size(), 1u);
    EXPECT_EQ(saved()[0].address, address_);
}

TEST_F(ReconnectionBookTest, ASaveThatFailedIsMadeUpFor) {
    const std::string directory = librats_test::scratch_name("books");
    test::remove(directory);
    ReconnectionService::Config config;
    config.store_path = directory + "/book.json";
    start(config);
    service_->add(address_);
    loop_.settle();
    std::this_thread::sleep_for(100ms);
    EXPECT_FALSE(test::exists(config.store_path));
    ASSERT_OK(degitx::sys::create_directories(directory));
    service_->stop();
    EXPECT_TRUE(test::exists(config.store_path));
    test::remove(directory);
}

// ── Restarts, and a network that changes ────────────────────────────────────

TEST_F(ReconnectionScheduleTest, ARestartedServiceGoesOn) {
    start();
    service_->add(address_);
    EXPECT_FALSE(dials(address_, 1).empty());
    network_.refuses = false;
    dials(address_, 5);
    service_->stop();
    loop_.advance(10s);
    EXPECT_TRUE(network_.dialed().empty());
    const Address other = make_address("10.0.0.2", 4001);
    service_->add(other);
    ASSERT_OK(service_->start());
    loop_.settle();
    const std::vector<Address> dialed = network_.dialed();
    EXPECT_EQ(dialed.size(), 2u) << "the dial that was under way is not waited for";
}

// The dials of a lost peer, which went out on the network that went.
TEST(ReconnectionServiceTest, AnotherNetworkBeginsTheDialsOfALostPeerAnew) {
    test::MeddledNetwork network;
    Node us(quick_to_lose());
    Node them(quick_to_lose());
    ReconnectionService::Config config = redialing_the_lost(60s);
    config.base_backoff = config.max_backoff = 1h;
    auto& service =
        us.add_subsystem(std::make_unique<test::Meddled<ReconnectionService>>(network, config))
            ->subsystem;
    ASSERT_OK(us.start());
    ASSERT_OK(them.start());
    UdpPath path(them.listen_port());
    us.connect(path.address());
    ASSERT_TRUE(wait_for([&] { return us.peer_count() == 1; }));
    path.dead = true;
    them.stop();
    ASSERT_TRUE(wait_for([&] { return network.dialed > 0; }, 5s));
    std::this_thread::sleep_for(300ms);
    service.add(make_address("127.0.0.1", 1)); // not lost, and dialed once
    std::this_thread::sleep_for(300ms);
    const int dialed = network.dialed;
    network.events->emit(NetworkChanged{});
    EXPECT_TRUE(wait_for([&] { return network.dialed == 2 * dialed - 1; }, 3s)) << dialed;
    std::this_thread::sleep_for(300ms);
    EXPECT_EQ(network.dialed, 2 * dialed - 1);
    us.stop();
}
