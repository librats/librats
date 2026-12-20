#include <gtest/gtest.h>

#include "librats/bittorrent/peer_connection.h"
#include "librats/bittorrent/reactor.h"
#include "librats/bittorrent/types.h"
#include "test_bytes.h"
#include "test_loopback.h"

#include <array>
#include <functional>
#include <memory>
#include <span>
#include <utility>

using namespace librats;
using namespace librats::bittorrent;

namespace {

using librats_test::tcp_pair;

// Records everything that arrives so tests can assert on it.
struct Recorder : PeerConnection::Observer {
    bool          handshaked = false;
    InfoHash      hs_info{};
    PeerId        hs_peer{};
    bool          got_bitfield = false;
    Bitfield      bitfield;
    bool          got_interest = false, interested = false;
    bool          got_choke = false, choked = true;
    bool          got_have = false;
    int           have_count = 0;
    std::uint32_t have_piece = 0;
    bool          got_request = false;
    std::uint32_t rq_piece = 0, rq_off = 0, rq_len = 0;
    bool          got_piece = false;
    std::uint32_t pc_piece = 0, pc_off = 0;
    Bytes         pc_data;
    bool          got_extended = false;
    std::uint8_t  ext_id = 0;
    Bytes         ext_payload;
    bool          got_port = false;
    std::uint16_t port = 0;
    bool          closed = false;

    void on_handshake(PeerConnection&, const InfoHash& ih, const PeerId& pid) override {
        handshaked = true; hs_info = ih; hs_peer = pid;
    }
    void on_bitfield(PeerConnection&, const Bitfield& bf) override { got_bitfield = true; bitfield = bf; }
    void on_interest(PeerConnection&, bool i) override { got_interest = true; interested = i; }
    void on_choke(PeerConnection&, bool c) override { got_choke = true; choked = c; }
    void on_have(PeerConnection&, std::uint32_t p) override { got_have = true; ++have_count; have_piece = p; }
    void on_request(PeerConnection&, std::uint32_t p, std::uint32_t o, std::uint32_t l) override {
        got_request = true; rq_piece = p; rq_off = o; rq_len = l;
    }
    void on_piece(PeerConnection&, std::uint32_t p, std::uint32_t o, ByteView d) override {
        got_piece = true; pc_piece = p; pc_off = o; pc_data = d.to_bytes();
    }
    void on_extended(PeerConnection&, std::uint8_t id, ByteView p) override {
        got_extended = true; ext_id = id; ext_payload = p.to_bytes();
    }
    void on_port(PeerConnection&, std::uint16_t p) override { got_port = true; port = p; }
    void on_closed(PeerConnection&, const std::string&) override { closed = true; }
};

class BtPeerConnection : public ::testing::Test {
protected:
    void SetUp() override {
        auto [a, b] = tcp_pair(r_.loop());
        for (std::size_t i = 0; i < 20; ++i) info_[i] = std::uint8_t(i + 1);
        pa_ = generate_peer_id("-LR0001-");
        pb_ = generate_peer_id("-LR0002-");
        a_ = std::make_unique<PeerConnection>(r_, std::make_unique<TcpPeerLink>(std::move(a)),
                                              /*outgoing=*/true,  info_, pa_, num_pieces_, &obs_a_);
        b_ = std::make_unique<PeerConnection>(r_, std::make_unique<TcpPeerLink>(std::move(b)),
                                              /*outgoing=*/false, info_, pb_, num_pieces_, &obs_b_);
        a_->start();
        b_->start();
    }
    void TearDown() override { a_.reset(); b_.reset(); }

    void pump(std::function<bool()> done) {
        for (int i = 0; i < 4000 && !done(); ++i) r_.run_one(2);
    }

    Reactor       r_;
    InfoHash      info_{};
    PeerId        pa_{}, pb_{};
    std::uint32_t num_pieces_ = 4;
    Recorder      obs_a_, obs_b_;
    std::unique_ptr<PeerConnection> a_, b_;
};

} // namespace

TEST_F(BtPeerConnection, HandshakeExchangesIdentities) {
    pump([&] { return a_->handshake_done() && b_->handshake_done(); });
    ASSERT_TRUE(a_->handshake_done());
    ASSERT_TRUE(b_->handshake_done());

    EXPECT_TRUE(obs_a_.handshaked);
    EXPECT_TRUE(obs_b_.handshaked);
    EXPECT_EQ(obs_a_.hs_info, info_);
    EXPECT_EQ(obs_a_.hs_peer, pb_);   // A learned B's peer id
    EXPECT_EQ(obs_b_.hs_peer, pa_);   // B learned A's peer id
}

TEST_F(BtPeerConnection, BitfieldAndInterest) {
    pump([&] { return a_->handshake_done() && b_->handshake_done(); });

    Bitfield bf(num_pieces_, false);
    bf.set(0);
    bf.set(2);
    a_->send_bitfield(bf);
    b_->send_interested();

    pump([&] { return obs_b_.got_bitfield && a_->peer_interested(); });
    EXPECT_TRUE(obs_b_.got_bitfield);
    EXPECT_EQ(obs_b_.bitfield, bf);
    EXPECT_TRUE(a_->peer_interested());
    EXPECT_TRUE(obs_a_.got_interest);
    EXPECT_TRUE(obs_a_.interested);
}

TEST_F(BtPeerConnection, ChokeUnchoke) {
    pump([&] { return a_->handshake_done() && b_->handshake_done(); });

    a_->send_unchoke();
    pump([&] { return obs_b_.got_choke; });
    EXPECT_FALSE(b_->peer_choking());
    EXPECT_FALSE(obs_b_.choked);
}

TEST_F(BtPeerConnection, HaveUpdatesPeerBitfield) {
    pump([&] { return a_->handshake_done() && b_->handshake_done(); });

    a_->send_have(3);
    pump([&] { return obs_b_.got_have; });
    EXPECT_EQ(obs_b_.have_piece, 3u);
    EXPECT_TRUE(b_->peer_bitfield().get(3));
}

// A redundant HAVE (a piece the peer already advertised) must not re-fire on_have,
// or the picker would count the peer's availability for that piece twice.
TEST_F(BtPeerConnection, RedundantHaveDoesNotRefire) {
    pump([&] { return a_->handshake_done() && b_->handshake_done(); });

    a_->send_have(2);
    pump([&] { return obs_b_.have_count == 1; });
    ASSERT_EQ(obs_b_.have_count, 1);
    EXPECT_TRUE(b_->peer_bitfield().get(2));

    // Send the same piece again (redundant → must be ignored) followed by a new
    // piece (must fire). The wire is ordered, so once piece 3 arrives we know the
    // redundant piece-2 HAVE has already been processed — and dropped.
    a_->send_have(2);   // redundant
    a_->send_have(3);   // new
    pump([&] { return obs_b_.have_piece == 3; });
    EXPECT_EQ(obs_b_.have_count, 2);   // the two distinct HAVEs, not three
    EXPECT_TRUE(b_->peer_bitfield().get(3));
}

TEST_F(BtPeerConnection, RequestThenPiece) {
    pump([&] { return a_->handshake_done() && b_->handshake_done(); });

    // B requests a block from A.
    b_->send_request(1, 0, 16384);
    pump([&] { return obs_a_.got_request; });
    EXPECT_EQ(obs_a_.rq_piece, 1u);
    EXPECT_EQ(obs_a_.rq_off, 0u);
    EXPECT_EQ(obs_a_.rq_len, 16384u);

    // A serves the block.
    Bytes block(16384);
    for (std::size_t i = 0; i < block.size(); ++i) block[i] = std::uint8_t(i * 7 + 1);
    a_->send_piece(1, 0, block);  // copies; `block` is compared against below

    pump([&] { return obs_b_.got_piece; });
    EXPECT_EQ(obs_b_.pc_piece, 1u);
    EXPECT_EQ(obs_b_.pc_off, 0u);
    EXPECT_EQ(obs_b_.pc_data, block);
}

TEST_F(BtPeerConnection, ExtendedAndPort) {
    pump([&] { return a_->handshake_done() && b_->handshake_done(); });

    Bytes payload{0x64, 0x65, 0x65};  // "dee" — opaque to this layer
    a_->send_extended(1, ByteView(payload));
    a_->send_port(6881);

    pump([&] { return obs_b_.got_extended && obs_b_.got_port; });
    EXPECT_EQ(obs_b_.ext_id, 1);
    EXPECT_EQ(obs_b_.ext_payload, payload);
    EXPECT_EQ(obs_b_.port, 6881);
}

// A second bitfield is a protocol violation (BEP 3: at most one, sent first): it
// would re-add the peer's availability in the picker with no matching decrement.
// The receiver must reject it by closing.
TEST_F(BtPeerConnection, DuplicateBitfieldClosesConnection) {
    pump([&] { return a_->handshake_done() && b_->handshake_done(); });

    Bitfield bf(num_pieces_, false);
    bf.set(1);
    a_->send_bitfield(bf);
    a_->send_bitfield(bf);  // illegal second bitfield

    pump([&] { return b_->closed(); });
    EXPECT_TRUE(obs_b_.got_bitfield);  // the first one was delivered
    EXPECT_TRUE(b_->closed());         // the duplicate closed the link
}

// A bitfield whose byte length doesn't match ceil(num_pieces/8) is malformed and
// must be rejected rather than silently padded/truncated.
TEST_F(BtPeerConnection, WrongSizeBitfieldClosesConnection) {
    pump([&] { return a_->handshake_done() && b_->handshake_done(); });

    // b_ knows num_pieces_ == 4 (1 byte expected); send a 12-bit (2-byte) bitfield.
    Bitfield oversized(num_pieces_ + 8, false);
    a_->send_bitfield(oversized);

    pump([&] { return b_->closed(); });
    EXPECT_TRUE(b_->closed());
    EXPECT_FALSE(obs_b_.got_bitfield);  // never accepted
}

// A bitfield arriving after a HAVE (i.e. not the first piece-state message) is
// likewise rejected — otherwise its availability would double-count over the HAVE.
TEST_F(BtPeerConnection, BitfieldAfterHaveRejected) {
    pump([&] { return a_->handshake_done() && b_->handshake_done(); });

    a_->send_have(0);
    Bitfield bf(num_pieces_, false);
    bf.set(2);
    a_->send_bitfield(bf);

    pump([&] { return b_->closed(); });
    EXPECT_TRUE(obs_b_.got_have);
    EXPECT_FALSE(obs_b_.got_bitfield);
    EXPECT_TRUE(b_->closed());
}

// Standalone (own sockets): a peer whose info-hash differs rejects the handshake.
TEST(BtPeerConnectionStandalone, MismatchedInfoHashCloses) {
    Reactor r;
    auto [sa, sb] = tcp_pair(r.loop());
    InfoHash mine{};  mine[0]  = 0x01;
    InfoHash other{}; other[0] = 0xFF;
    PeerId pa = generate_peer_id("-LR0001-");
    PeerId pb = generate_peer_id("-LR0002-");
    Recorder oa, ob;

    PeerConnection a(r, std::make_unique<TcpPeerLink>(std::move(sa)), /*outgoing=*/true,  mine,  pa, 4, &oa);
    PeerConnection b(r, std::make_unique<TcpPeerLink>(std::move(sb)), /*outgoing=*/false, other, pb, 4, &ob);
    a.start();
    b.start();

    for (int i = 0; i < 2000 && !b.closed(); ++i) r.run_one(2);
    EXPECT_TRUE(b.closed());
}

// BEP 3's messages, byte for byte, as a peer of another make sends and receives them.
TEST(BtPeerConnectionStandalone, MessagesAreTheBytesOfBep3) {
    using librats::test::hex;
    using librats::test::operator+;
    Reactor r;
    auto [ours, theirs] = tcp_pair(r.loop());
    InfoHash info{};
    info.fill(0x11);
    PeerId id{};
    id.fill(0x22);
    Recorder       seen;
    PeerConnection conn(r, std::make_unique<TcpPeerLink>(std::move(ours)), /*outgoing=*/true, info, id, 64, &seen);
    conn.start();

    Bytes      received;
    const auto pump = [&](std::size_t size) {
        for (int i = 0; i < 4000 && received.size() < size; ++i) {
            r.run_one(2);
            std::array<std::byte, 256> buf;
            const auto got = theirs.try_read_some(buf);
            if (!got) break;
            const ByteView part = to_uint8(std::span<const std::byte>(buf).first(got->bytes));
            received.insert(received.end(), part.begin(), part.end());
        }
    };
    pump(68);
    ASSERT_EQ(received.size(), 68u) << "the handshake";
    received.clear();

    const Bytes sent = librats::test::ascii("\x13" "BitTorrent protocol") + Bytes(8, 0) + Bytes(20, 0x11) +
                       Bytes(20, 0x33) +
                       hex("00000005 04 00000007"                        // have 7
                           "0000000d 06 00000001 00004000 00000800"      // request
                           "0000000b 07 00000002 00008000") + librats::test::ascii("ab") +   // piece
                       hex("00000003 09 1ae1");                          // port
    ASSERT_EQ(theirs.try_write_some(ByteView(sent).as_bytes()).value().bytes, sent.size());
    for (int i = 0; i < 4000 && !seen.got_port; ++i) r.run_one(2);
    EXPECT_EQ(seen.have_piece, 7u);
    EXPECT_EQ(seen.rq_piece, 1u);
    EXPECT_EQ(seen.rq_off, 0x4000u);
    EXPECT_EQ(seen.rq_len, 0x800u);
    EXPECT_EQ(seen.pc_piece, 2u);
    EXPECT_EQ(seen.pc_off, 0x8000u);
    EXPECT_EQ(seen.pc_data, librats::test::ascii("ab"));
    EXPECT_EQ(seen.port, 6881u);

    received.clear();
    conn.send_have(7);
    conn.send_request(1, 0x4000, 0x800);
    conn.send_piece(2, 0x8000, librats::test::ascii("ab"));
    conn.send_cancel(1, 0x4000, 0x800);
    conn.send_port(6881);
    conn.send_extended(3, ByteView(std::string("xy")));
    const Bytes expected = hex("00000005 04 00000007"
                               "0000000d 06 00000001 00004000 00000800"
                               "0000000b 07 00000002 00008000 6162"
                               "0000000d 08 00000001 00004000 00000800"
                               "00000003 09 1ae1"
                               "00000004 14 03 7879");
    pump(expected.size());
    EXPECT_EQ(received, expected);
}
