#include "librats/wire/address_codec.h"

#include <degitx/core/byte_io.hpp>

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "test_address.h"

namespace {

using namespace librats;

// Reads `bytes` as one address that fills them.
std::optional<Address> read_all(const Bytes& bytes) {
    degitx::ByteReader in(ByteView(bytes).as_bytes());
    const auto address = read_address(in);
    return in.empty() ? address : std::nullopt;
}

// The bytes are pinned: nodes of other versions read them.
TEST(AddressCodec, WireForm) {
    Bytes out;
    append_address(out, make_address("203.0.113.7", 6881));
    EXPECT_EQ(out, (Bytes{4, 203, 0, 113, 7, 0x1A, 0xE1}));
    EXPECT_EQ(read_all(out), make_address("203.0.113.7", 6881));

    out.clear();
    append_address(out, make_address("2001:db8::1", 443));
    EXPECT_EQ(out,
              (Bytes{16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x01, 0xBB}));
    EXPECT_EQ(out.size(), kMaxAddressSize);
    EXPECT_EQ(read_all(out), make_address("2001:db8::1", 443));
}

TEST(AddressCodec, ReadsOneAfterAnother) {
    Bytes out;
    append_address(out, make_address("10.0.0.1", 1));
    append_address(out, make_address("::1", 2));
    out.push_back(0xAA);

    degitx::ByteReader in(ByteView(out).as_bytes());
    EXPECT_EQ(read_address(in), make_address("10.0.0.1", 1));
    EXPECT_EQ(read_address(in), make_address("::1", 2));
    EXPECT_EQ(in.remaining(), 1u);
}

// Another host's interface numbers mean nothing here, so none is sent.
TEST(AddressCodec, LeavesOutTheZone) {
    Bytes out;
    append_address(out, make_address("fe80::1%7", 6881));
    EXPECT_EQ(read_all(out), make_address("fe80::1", 6881));
}

TEST(AddressCodec, EveryTruncationIsMalformed) {
    for (const char* address : {"203.0.113.7", "2001:db8::1"}) {
        Bytes whole;
        append_address(whole, make_address(address, 6881));
        for (std::size_t size = 0; size < whole.size(); ++size) {
            const Bytes cut(whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(size));
            degitx::ByteReader in(ByteView(cut).as_bytes());
            EXPECT_FALSE(read_address(in)) << address << " cut to " << size;
        }
    }
}

TEST(AddressCodec, OnlyTheTwoAddressLengthsExist) {
    for (unsigned length = 0; length <= 255; ++length) {
        Bytes message(1 + length + 2, 1);
        message[0] = static_cast<std::uint8_t>(length);
        EXPECT_EQ(read_all(message).has_value(), length == 4 || length == 16) << length;
    }
}

// The examples' bytes follow from the form itself; the DHT's known-answer messages pin it again.
TEST(CompactAddress, WireForm) {
    std::string out;
    append_compact_address(out, make_address("203.0.113.7", 6881));
    EXPECT_EQ(out, std::string("\xCB\x00\x71\x07\x1A\xE1", kCompactV4Size));
    EXPECT_EQ(read_compact_address(out), make_address("203.0.113.7", 6881));

    out.clear();
    append_compact_address(out, make_address("2001:db8::1", 443));
    EXPECT_EQ(out,
              std::string("\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01\x01\xBB", kCompactV6Size));
    EXPECT_EQ(read_compact_address(out), make_address("2001:db8::1", 443));
}

TEST(CompactAddress, AListKeepsItsWholeRecords) {
    std::string list;
    append_compact_address(list, make_address("10.0.0.1", 1));
    append_compact_address(list, make_address("10.0.0.2", 2));
    const std::vector<Address> both{make_address("10.0.0.1", 1), make_address("10.0.0.2", 2)};

    EXPECT_EQ(read_compact_v4_addresses(list), both);
    EXPECT_EQ(read_compact_v4_addresses(list + "12345"), both);
    EXPECT_EQ(read_compact_v4_addresses(std::string_view(list).substr(0, 11)).size(), 1u);
    EXPECT_TRUE(read_compact_v4_addresses("12345").empty());
    EXPECT_TRUE(read_compact_v4_addresses("").empty());
}

} // namespace
