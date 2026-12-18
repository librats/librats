// KRPC encoding and decoding: canonical bytes, round trips, and what a hostile datagram gets.

#include "librats/dht/krpc.h"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "test_status.h"

namespace librats {
namespace {

std::vector<std::uint8_t> bytes_of(std::string_view text) {
    return {text.begin(), text.end()};
}

std::string text_of(const std::vector<std::uint8_t>& bytes) {
    return {bytes.begin(), bytes.end()};
}

NodeId id_of(char fill) {
    NodeId id{};
    id.fill(static_cast<std::uint8_t>(fill));
    return id;
}

// Decoding `datagram` fails with a parse error.
::testing::AssertionResult rejects(std::string_view datagram) {
    const Result<KrpcMessage> message = KrpcProtocol::decode_message(bytes_of(datagram));
    if (message) {
        return ::testing::AssertionFailure() << "decoded";
    }
    if (message.error().code() != Errc::parse_error) {
        return ::testing::AssertionFailure() << message.error().message();
    }
    return ::testing::AssertionSuccess() << message.error().message();
}

// The bytes of id_of(fill).
std::string id_text(char fill) {
    std::string text(20, fill);
    return text;
}

// A numeric address literal.
IpAddress ip_of(std::string_view literal) {
    return Address(literal, 0).ip;
}

TEST(Krpc, EncodesPingQueryCanonically) {
    const KrpcMessage query = KrpcProtocol::create_ping_query("aa", id_of('A'));
    EXPECT_EQ(text_of(KrpcProtocol::encode_message(query)),
              "d1:ad2:id20:" + id_text('A') + "e1:q4:ping1:t2:aa1:y1:qe");
}

TEST(Krpc, EncodesAnnounceKeysInOrder) {
    const KrpcMessage query = KrpcProtocol::create_announce_peer_query(
        "bb", id_of('A'), id_of('B'), 6881, "tok", /*implied_port=*/true);
    EXPECT_EQ(text_of(KrpcProtocol::encode_message(query)),
              "d1:ad2:id20:" + id_text('A') + "12:implied_porti1e9:info_hash20:" + id_text('B') +
                  "4:porti6881e5:token3:toke1:q13:announce_peer1:t2:bb1:y1:qe");
}

TEST(Krpc, EncodesResponseAndError) {
    KrpcMessage reply = KrpcProtocol::create_get_peers_response("cc", id_of('B'),
                                                                {Address("1.2.3.4", 0x0102)}, "tk");
    reply.external_ip = ip_of("5.6.7.8");
    reply.external_port = 0x0304;
    EXPECT_EQ(text_of(KrpcProtocol::encode_message(reply)),
              std::string("d2:ip6:\x05\x06\x07\x08\x03\x04"
                          "1:rd2:id20:") +
                  id_text('B') +
                  "5:token2:tk6:valuesl6:\x01\x02\x03\x04\x01\x02"
                  "ee1:t2:cc1:y1:re");

    const KrpcMessage error =
        KrpcProtocol::create_error("dd", KrpcErrorCode::ProtocolError, "Invalid token");
    EXPECT_EQ(text_of(KrpcProtocol::encode_message(error)),
              "d1:eli203e13:Invalid tokene1:t2:dd1:y1:ee");
}

TEST(Krpc, RoundTripsEveryQuery) {
    const NodeId sender = id_of('S');
    const NodeId target = id_of('T');
    const std::vector<KrpcMessage> queries = {
        KrpcProtocol::create_ping_query("t1", sender),
        KrpcProtocol::create_find_node_query("t2", sender, target),
        KrpcProtocol::create_get_peers_query("t3", sender, target),
        KrpcProtocol::create_announce_peer_query("t4", sender, target, 51413, "secret"),
    };
    for (const KrpcMessage& query : queries) {
        const Result<KrpcMessage> back =
            KrpcProtocol::decode_message(KrpcProtocol::encode_message(query));
        ASSERT_OK(back);
        EXPECT_EQ(back->type, KrpcMessageType::Query);
        EXPECT_EQ(back->query_type, query.query_type);
        EXPECT_EQ(back->transaction_id, query.transaction_id);
        EXPECT_EQ(back->sender_id, sender);
        EXPECT_EQ(back->target_id, query.target_id);
        EXPECT_EQ(back->info_hash, query.info_hash);
        EXPECT_EQ(back->port, query.port);
        EXPECT_EQ(back->token, query.token);
    }
}

TEST(Krpc, RoundTripsResponseAndError) {
    KrpcMessage reply = KrpcProtocol::create_get_peers_response_with_nodes(
        std::string("\x00\xff", 2), id_of('R'),
        {KrpcNode(id_of('1'), ip_of("10.0.0.1"), 6881),
         KrpcNode(id_of('2'), ip_of("2001:db8::2"), 6882)},
        "token");
    reply.peers = {Address("10.0.0.9", 1000), Address("2001:db8::9", 2000)};
    reply.external_ip = ip_of("2001:db8::77");
    reply.external_port = 7777;

    const Result<KrpcMessage> back =
        KrpcProtocol::decode_message(KrpcProtocol::encode_message(reply));
    ASSERT_OK(back);
    EXPECT_EQ(back->type, KrpcMessageType::Response);
    EXPECT_EQ(back->transaction_id, std::string("\x00\xff", 2));
    EXPECT_EQ(back->response_id, id_of('R'));
    ASSERT_EQ(back->nodes.size(), 2U);
    EXPECT_EQ(back->nodes[0].id, id_of('1'));
    EXPECT_EQ(back->nodes[1].ip.to_string(), "2001:db8::2");
    ASSERT_EQ(back->peers.size(), 2U);
    EXPECT_EQ(back->peers[1].ip.to_string(), "2001:db8::9");
    EXPECT_EQ(back->peers[1].port, 2000);
    EXPECT_EQ(back->token, "token");
    EXPECT_EQ(back->external_ip.to_string(), "2001:db8::77");
    EXPECT_EQ(back->external_port, 7777);

    const Result<KrpcMessage> error = KrpcProtocol::decode_message(KrpcProtocol::encode_message(
        KrpcProtocol::create_error("ee", KrpcErrorCode::MethodUnknown, "no such method")));
    ASSERT_OK(error);
    EXPECT_EQ(error->type, KrpcMessageType::Error);
    EXPECT_EQ(error->error_code, KrpcErrorCode::MethodUnknown);
    EXPECT_EQ(error->error_message, "no such method");
}

// Other clients do not always sort their keys or omit leading zeros.
TEST(Krpc, DecodesNonCanonicalInput) {
    const Result<KrpcMessage> query = KrpcProtocol::decode_message(
        bytes_of("d1:y1:q1:t2:aa1:q9:find_node1:ad6:target020:" + std::string(20, 'T') +
                 "2:id20:" + id_text('A') + "ee"));
    ASSERT_OK(query);
    EXPECT_EQ(query->query_type, KrpcQueryType::FindNode);
    EXPECT_EQ(query->target_id, id_of('T'));
    EXPECT_EQ(query->sender_id, id_of('A'));
}

// An unknown method is answered like a ping; an announce may leave the port to the UDP
// source.
TEST(Krpc, DecodesUnknownMethodAndImpliedPort) {
    const Result<KrpcMessage> unknown = KrpcProtocol::decode_message(
        bytes_of("d1:ad2:id20:" + id_text('A') + "e1:q17:sample_infohashes1:t2:aa1:y1:qe"));
    ASSERT_OK(unknown);
    EXPECT_EQ(unknown->query_type, KrpcQueryType::Ping);

    const Result<KrpcMessage> announce = KrpcProtocol::decode_message(
        bytes_of("d1:ad2:id20:" + id_text('A') + "12:implied_porti1e9:info_hash20:" + id_text('B') +
                 "5:token1:xe1:q13:announce_peer1:t2:aa1:y1:qe"));
    ASSERT_OK(announce);
    EXPECT_TRUE(announce->implied_port);
    EXPECT_EQ(announce->port, 0);
}

TEST(Krpc, RejectsMalformedDatagrams) {
    const std::string args = "d2:id20:" + id_text('A');
    EXPECT_TRUE(rejects(""));
    EXPECT_TRUE(rejects("garbage"));
    EXPECT_TRUE(rejects("i1e"));
    EXPECT_TRUE(rejects("le"));
    EXPECT_TRUE(rejects("d1:t2:aae"));                              // no type
    EXPECT_TRUE(rejects("d1:t2:aa1:y1:xe"));                        // unknown type
    EXPECT_TRUE(rejects("d1:ti1e1:y1:qe"));                         // transaction not a string
    EXPECT_TRUE(rejects("d1:q4:ping1:t2:aa1:y1:qe"));               // no arguments
    EXPECT_TRUE(rejects("d1:ad2:id3:abce1:q4:ping1:t2:aa1:y1:qe")); // short id
    EXPECT_TRUE(rejects("d1:a" + args + "e1:q9:find_node1:t2:aa1:y1:qe")); // no target
    EXPECT_TRUE(rejects("d1:a" + args + "9:info_hash19:" + std::string(19, 'x') +
                        "e1:q9:get_peers1:t2:aa1:y1:qe"));
    const std::string announce = "d1:a" + args + "9:info_hash20:" + id_text('B');
    EXPECT_TRUE(rejects(announce + "5:token1:xe1:q13:announce_peer1:t2:aa1:y1:qe")); // no port
    EXPECT_TRUE(rejects(announce + "4:porti70000e5:token1:xe1:q13:announce_peer1:t2:aa1:y1:qe"));
    EXPECT_TRUE(rejects(announce + "4:porti6881ee1:q13:announce_peer1:t2:aa1:y1:qe")); // no token
    EXPECT_TRUE(rejects("d1:rd2:id2:xxe1:t2:aa1:y1:re"));   // short responder id
    EXPECT_TRUE(rejects("d1:t2:aa1:y1:re"));                // no reply
    EXPECT_TRUE(rejects("d1:eli201ee1:t2:aa1:y1:ee"));      // error without text
    EXPECT_TRUE(rejects("d1:el3:abci201ee1:t2:aa1:y1:ee")); // error the wrong way round
    EXPECT_TRUE(rejects("d1:t2:aa1:t2:bb1:y1:qe"));         // repeated key
    EXPECT_TRUE(
        rejects("d1:ad2:id20:" + id_text('A') + "e1:q4:ping1:t2:aa1:y1:qeX")); // trailing byte
}

// A bencode error says where the datagram went wrong.
TEST(Krpc, DecodeErrorNamesTheOffset) {
    const Result<KrpcMessage> message = KrpcProtocol::decode_message(bytes_of("d1:t2:aa1:y"));
    ASSERT_FALSE(message);
    EXPECT_EQ(message.error().code(), Errc::parse_error);
    EXPECT_NE(message.error().message().find("offset"), std::string::npos)
        << message.error().message();
}

// Fields that are optional and malformed are dropped; the rest of the message is kept.
TEST(Krpc, SkipsMalformedOptionalFields) {
    const Result<KrpcMessage> reply = KrpcProtocol::decode_message(bytes_of(
        "d2:ipi5e1:rd2:id20:" + id_text('B') + "5:nodes5:short5:tokeni1e6:valuesli1e7:1234567" +
        std::string("6:\x01\x02\x03\x04\x00\x50", 8) + "ee1:t2:aa1:y1:re"));
    ASSERT_OK(reply);
    EXPECT_TRUE(reply->nodes.empty());
    EXPECT_TRUE(reply->token.empty());
    EXPECT_TRUE(reply->external_ip.is_unspecified());
    ASSERT_EQ(reply->peers.size(), 1U);
    EXPECT_EQ(reply->peers[0].ip.to_string(), "1.2.3.4");
    EXPECT_EQ(reply->peers[0].port, 80);

    const Result<KrpcMessage> query = KrpcProtocol::decode_message(bytes_of(
        "d1:ad2:id20:" + id_text('A') + "4:wantl2:n4i6e2:n52:n6ee1:q4:ping1:t2:aa1:y1:qe"));
    ASSERT_OK(query);
    EXPECT_EQ(query->want, (std::vector<std::string>{"n4", "n6"}));

    const Result<KrpcMessage> error =
        KrpcProtocol::decode_message(bytes_of("d1:eli99999999999e1:xe1:t2:aa1:y1:ee"));
    ASSERT_OK(error);
    EXPECT_EQ(error->error_code, KrpcErrorCode::GenericError);
}

// Every proper prefix of a valid datagram is refused, and nothing throws.
TEST(Krpc, RefusesEveryTruncation) {
    KrpcMessage reply = KrpcProtocol::create_find_node_response(
        "tt", id_of('R'), {KrpcNode(id_of('1'), ip_of("10.0.0.1"), 6881)});
    reply.peers = {Address("10.0.0.9", 1000)};
    const std::vector<std::uint8_t> full = KrpcProtocol::encode_message(reply);
    ASSERT_OK(KrpcProtocol::decode_message(full));
    for (std::size_t size = 0; size < full.size(); ++size) {
        const std::vector<std::uint8_t> prefix(full.begin(),
                                               full.begin() + static_cast<std::ptrdiff_t>(size));
        EXPECT_FALSE(KrpcProtocol::decode_message(prefix)) << "prefix of " << size << " bytes";
    }
}

} // namespace
} // namespace librats
