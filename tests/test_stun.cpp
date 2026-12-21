/**
 * @file test_stun.cpp
 * @brief Unit tests for STUN protocol implementation
 */

#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include "librats/nat/stun.h"
#include "test_address.h"
#include "test_status.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/task.hpp>
#include <degitx/async/task_scope.hpp>
#include <degitx/async/timeout.hpp>
#include <degitx/net/udp.hpp>

#include <array>
#include <chrono>
#include <span>

using namespace librats;

// ============================================================================
// Test Fixtures
// ============================================================================

class StunTest : public ::testing::Test {};

// ============================================================================
// StunMessage Tests
// ============================================================================

TEST_F(StunTest, MessageTypeClassification) {
    StunMessage request(StunMessageType::BindingRequest);
    EXPECT_TRUE(request.is_request());
    EXPECT_FALSE(request.is_success_response());
    EXPECT_EQ(request.get_class(), StunMessageClass::Request);
    
    StunMessage success_response;
    success_response.type = StunMessageType::BindingSuccessResponse;
    EXPECT_FALSE(success_response.is_request());
    EXPECT_TRUE(success_response.is_success_response());
    EXPECT_EQ(success_response.get_class(), StunMessageClass::SuccessResponse);
    
    StunMessage error_response;
    error_response.type = StunMessageType::BindingErrorResponse;
    EXPECT_FALSE(error_response.is_request());
    EXPECT_FALSE(error_response.is_success_response());
    EXPECT_EQ(error_response.get_class(), StunMessageClass::ErrorResponse);

    StunMessage indication;
    indication.type = StunMessageType::BindingIndication;
    EXPECT_EQ(indication.get_class(), StunMessageClass::Indication);
}

TEST_F(StunTest, TransactionIdGeneration) {
    StunMessage msg1(StunMessageType::BindingRequest);
    StunMessage msg2(StunMessageType::BindingRequest);
    
    // Transaction IDs should be random and different
    EXPECT_NE(msg1.transaction_id, msg2.transaction_id);
    
    // Should be 12 bytes
    EXPECT_EQ(msg1.transaction_id.size(), STUN_TRANSACTION_ID_SIZE);
}

TEST_F(StunTest, BasicSerialization) {
    StunMessage msg(StunMessageType::BindingRequest);
    
    auto data = msg.serialize();
    
    // Minimum size: 20 bytes header
    EXPECT_GE(data.size(), STUN_HEADER_SIZE);
    
    // Check message type (Binding Request = 0x0001)
    EXPECT_EQ(data[0], 0x00);
    EXPECT_EQ(data[1], 0x01);
    
    // Check magic cookie
    EXPECT_EQ(data[4], 0x21);
    EXPECT_EQ(data[5], 0x12);
    EXPECT_EQ(data[6], 0xA4);
    EXPECT_EQ(data[7], 0x42);
}

TEST_F(StunTest, SerializationDeserialization) {
    StunMessage original(StunMessageType::BindingRequest);
    original.add_software("test-software");
    
    auto data = original.serialize();
    auto parsed = StunMessage::deserialize(data);
    
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->type, original.type);
    EXPECT_EQ(parsed->transaction_id, original.transaction_id);
    
    // Check software attribute was preserved
    const auto* attr = parsed->find_attribute(StunAttributeType::Software);
    ASSERT_NE(attr, nullptr);
    std::string software(attr->value.begin(), attr->value.end());
    EXPECT_EQ(software, "test-software");
}

TEST_F(StunTest, IsStunMessage) {
    StunMessage msg(StunMessageType::BindingRequest);
    auto data = msg.serialize();
    
    EXPECT_TRUE(StunMessage::is_stun_message(data));
    
    // Not STUN: too short
    std::vector<uint8_t> short_data = {0x00, 0x01};
    EXPECT_FALSE(StunMessage::is_stun_message(short_data));
    
    // Not STUN: wrong magic cookie
    std::vector<uint8_t> wrong_cookie = data;
    wrong_cookie[4] = 0xFF;
    EXPECT_FALSE(StunMessage::is_stun_message(wrong_cookie));
    
    // Not STUN: first two bits not zero
    std::vector<uint8_t> wrong_bits = data;
    wrong_bits[0] |= 0xC0;
    EXPECT_FALSE(StunMessage::is_stun_message(wrong_bits));
}

// ============================================================================
// XOR-MAPPED-ADDRESS Tests
// ============================================================================

TEST_F(StunTest, XorMappedAddressIPv4) {
    StunMessage msg(StunMessageType::BindingSuccessResponse);
    
    const Address addr = make_address("192.168.1.100", 12345);
    msg.add_xor_mapped_address(addr);
    
    // Serialize and deserialize
    auto data = msg.serialize();
    auto parsed = StunMessage::deserialize(data);
    
    ASSERT_TRUE(parsed.has_value());
    auto result = parsed->get_xor_mapped_address();
    
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(*result, addr);
}

TEST_F(StunTest, XorMappedAddressIPv6) {
    StunMessage msg(StunMessageType::BindingSuccessResponse);
    
    const Address addr = make_address("2001:db8::1", 8080);
    msg.add_xor_mapped_address(addr);
    
    auto data = msg.serialize();
    auto parsed = StunMessage::deserialize(data);
    
    ASSERT_TRUE(parsed.has_value());
    auto result = parsed->get_xor_mapped_address();
    
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(*result, addr);
}

// MAPPED-ADDRESS is the plain form some servers send, in either family.
TEST_F(StunTest, MappedAddressIsReadInBothFamilies) {
    StunMessage msg(StunMessageType::BindingSuccessResponse);
    msg.add_attribute(StunAttributeType::MappedAddress, {0, 1, 0x1F, 0x90, 192, 0, 2, 7});
    EXPECT_EQ(msg.get_mapped_address(), make_address("192.0.2.7", 8080));

    msg.attributes.clear();
    msg.add_attribute(StunAttributeType::MappedAddress,
                      {0, 2, 0x1F, 0x90, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    EXPECT_EQ(msg.get_mapped_address(), make_address("2001:db8::1", 8080));
}

TEST_F(StunTest, MalformedAddressesAreRefused) {
    const std::vector<std::vector<uint8_t>> malformed = {
        {},
        {0, 1},
        {0, 1, 0x1F, 0x90},                           // no address
        {0, 1, 0x1F, 0x90, 192, 0, 2},                // a byte short
        {0, 2, 0x1F, 0x90, 0x20, 0x01, 0x0d, 0xb8},   // IPv6 cut to 4 bytes
        {0, 3, 0x1F, 0x90, 192, 0, 2, 7},             // no such family
    };
    for (const auto& value : malformed) {
        StunMessage msg(StunMessageType::BindingSuccessResponse);
        msg.add_attribute(StunAttributeType::MappedAddress, value);
        msg.add_attribute(StunAttributeType::XorMappedAddress, value);
        EXPECT_FALSE(msg.get_mapped_address()) << value.size() << " bytes";
        EXPECT_FALSE(msg.get_xor_mapped_address()) << value.size() << " bytes";
    }
}

// stun_xor_address() on its own: RFC 5389 section 15.2. The vectors were computed by hand
// (address XOR magic cookie 0x2112A442, followed by the transaction ID for IPv6).
TEST_F(StunTest, XorAddressHelperMatchesTheRfcAndIsItsOwnInverse) {
    std::array<uint8_t, STUN_TRANSACTION_ID_SIZE> tid{};
    for (size_t i = 0; i < tid.size(); ++i) tid[i] = static_cast<uint8_t>(i + 1);

    const Address v4 = make_address("192.168.1.100", 8080);
    const Address x4 = stun_xor_address(v4, tid);
    EXPECT_EQ(x4, make_address("225.186.165.38", 16002));
    EXPECT_EQ(stun_xor_address(x4, tid), v4);

    const Address v6 = make_address("2001:db8::1", 8080);
    const Address x6 = stun_xor_address(v6, tid);
    EXPECT_EQ(x6, make_address("113:a9fa:102:304:506:708:90a:b0d", 16002));
    EXPECT_EQ(stun_xor_address(x6, tid), v6);
}

// ============================================================================
// Attribute Tests
// ============================================================================

TEST_F(StunTest, SoftwareAttribute) {
    StunMessage msg(StunMessageType::BindingRequest);
    msg.add_software("librats/1.0");
    
    auto data = msg.serialize();
    auto parsed = StunMessage::deserialize(data);
    
    ASSERT_TRUE(parsed.has_value());
    const auto* attr = parsed->find_attribute(StunAttributeType::Software);
    ASSERT_NE(attr, nullptr);
    
    std::string software(attr->value.begin(), attr->value.end());
    EXPECT_EQ(software, "librats/1.0");
}

// ============================================================================
// Asking a server
// ============================================================================

namespace {

// A STUN server on the loopback that says where each question came from; the first
// `unanswered` of them get lost.
degitx::async::Task<void> serve_stun(degitx::net::UdpSocket& socket, int& asked, int unanswered) {
    std::array<std::byte, 1500> buffer{};
    while (const auto question = co_await socket.receive_from(buffer)) {
        const auto request =
            StunMessage::deserialize(to_uint8(std::as_bytes(std::span(buffer)).first(question->size)));
        if (!request || !request->is_request() || ++asked <= unanswered) continue;
        StunMessage other(StunMessageType::BindingRequest);  // an answer to somebody else's
        other.type = StunMessageType::BindingSuccessResponse;
        other.add_xor_mapped_address(make_address("203.0.113.66", 1));
        StunMessage answer;
        answer.type = StunMessageType::BindingSuccessResponse;
        answer.transaction_id = request->transaction_id;
        answer.add_xor_mapped_address(question->from);
        for (const auto& datagram : {other.serialize(), answer.serialize()})
            EXPECT_OK(co_await socket.send_to(std::as_bytes(std::span(datagram)), question->from));
    }
}

}  // namespace

TEST_F(StunTest, AskStunIsToldWhereItWasSeen) {
    const auto loop = degitx::async::EventLoop::create().value();
    auto server = degitx::net::UdpSocket::bind(*loop, make_address("127.0.0.1", 0)).value();
    int asked = 0;
    const auto seen = degitx::async::sync_wait(
        *loop, [](degitx::net::UdpSocket& at, int& count) -> degitx::async::Task<Result<Address>> {
            degitx::async::TaskScope serving(co_await degitx::async::current_loop());
            serving.spawn(serve_stun(at, count, 1));
            const auto answer = co_await degitx::async::with_timeout(
                ask_stun(at.local_address().value()), std::chrono::seconds(10));
            serving.request_stop();
            co_await serving.join();
            co_return answer;
        }(server, asked));
    ASSERT_OK(seen);
    EXPECT_EQ(seen->ip, IpAddress::v4(127, 0, 0, 1));
    EXPECT_NE(seen->port, 0);
    EXPECT_EQ(asked, 2);  // the first was lost
}

// With no answer it goes on until it is stopped, and then ends at once.
TEST_F(StunTest, AskStunEndsWhenItsTimeIsUp) {
    const auto loop = degitx::async::EventLoop::create().value();
    const auto silent = degitx::net::UdpSocket::bind(*loop, make_address("127.0.0.1", 0)).value();
    const auto started = std::chrono::steady_clock::now();
    const auto seen = degitx::async::sync_wait(
        *loop, degitx::async::with_timeout(ask_stun(silent.local_address().value()),
                                           std::chrono::milliseconds(50)));
    EXPECT_EQ(seen, Errc::timed_out);
    EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds(1));
}

// ============================================================================
// Attribute Padding Tests
// ============================================================================

TEST_F(StunTest, AttributePadding) {
    // Attribute with 1-byte value should be padded to 4 bytes
    StunAttribute attr;
    attr.value = {0x01};
    EXPECT_EQ(attr.padded_length(), 4u);
    
    // Attribute with 4-byte value should not need padding
    attr.value = {0x01, 0x02, 0x03, 0x04};
    EXPECT_EQ(attr.padded_length(), 4u);
    
    // Attribute with 5-byte value should be padded to 8 bytes
    attr.value = {0x01, 0x02, 0x03, 0x04, 0x05};
    EXPECT_EQ(attr.padded_length(), 8u);
}

TEST_F(StunTest, MultipleAttributesSerialization) {
    StunMessage msg(StunMessageType::BindingSuccessResponse);
    msg.add_software("test/1.0");
    msg.add_xor_mapped_address(make_address("192.0.2.7", 8080));
    msg.add_attribute(StunAttributeType::MappedAddress, {0, 1, 0x1F, 0x90, 192, 0, 2, 7});
    
    auto data = msg.serialize();
    auto parsed = StunMessage::deserialize(data);
    
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->attributes.size(), 3u);
    
    // Verify all attributes are present
    EXPECT_NE(parsed->find_attribute(StunAttributeType::Software), nullptr);
    EXPECT_EQ(parsed->get_xor_mapped_address(), make_address("192.0.2.7", 8080));
    EXPECT_EQ(parsed->get_mapped_address(), make_address("192.0.2.7", 8080));
}

// ============================================================================
// Edge Cases
// ============================================================================

TEST_F(StunTest, EmptyMessageDeserialization) {
    std::vector<uint8_t> empty;
    auto result = StunMessage::deserialize(empty);
    EXPECT_FALSE(result.has_value());
}

TEST_F(StunTest, TruncatedMessageDeserialization) {
    StunMessage msg(StunMessageType::BindingRequest);
    auto data = msg.serialize();
    
    // Truncate the message
    data.resize(10);
    auto result = StunMessage::deserialize(data);
    EXPECT_FALSE(result.has_value());
}

TEST_F(StunTest, MessageWithInvalidLength) {
    StunMessage msg(StunMessageType::BindingRequest);
    auto data = msg.serialize();
    
    // Corrupt the length field
    data[2] = 0xFF;
    data[3] = 0xFF;
    
    // The attributes it claims are not there.
    EXPECT_FALSE(StunMessage::deserialize(data).has_value());
}

TEST_F(StunTest, AnAttributePastTheMessagesLengthIsNotRead) {
    StunMessage message(StunMessageType::BindingSuccessResponse);
    message.add_software("ab");
    const std::vector<uint8_t> alone = message.serialize();
    message.add_xor_mapped_address(make_address("192.0.2.7", 8080));
    std::vector<uint8_t> data = message.serialize();
    data[3] = alone[3];  // the length of the message with the first attribute only

    const auto parsed = StunMessage::deserialize(data);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->attributes.size(), 1u);
    EXPECT_FALSE(parsed->get_xor_mapped_address().has_value());

    // One whose own length reaches past it is not read either.
    data = alone;
    data[STUN_HEADER_SIZE + 3] = 200;
    data.resize(data.size() + 300);
    const auto overlong = StunMessage::deserialize(data);
    ASSERT_TRUE(overlong.has_value());
    EXPECT_TRUE(overlong->attributes.empty());
}

TEST_F(StunTest, FindNonexistentAttribute) {
    StunMessage msg(StunMessageType::BindingRequest);
    
    const auto* attr = msg.find_attribute(StunAttributeType::XorMappedAddress);
    EXPECT_EQ(attr, nullptr);
}
