#pragma once

// Bytes written out by hand, for tests that pin a wire format:
//
//     EXPECT_EQ(sent, hex("01 0004") + ascii("news"));
//
// A round trip through one implementation cannot tell that both of its halves changed together;
// a literal can.

#include "librats/core/bytes.h"

#include <degitx/core/encoding.hpp>

#include <algorithm>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>

namespace librats::test {

// Bytes from hexadecimal text; spaces may group them. A literal that is not hexadecimal is a
// mistake in the test and aborts it.
inline Bytes hex(std::string_view text) {
    std::string digits;
    for (const char c : text) {
        if (c != ' ') {
            digits += c;
        }
    }
    const auto decoded = degitx::hex_decode(digits).value();
    return to_uint8(std::as_bytes(std::span{decoded})).to_bytes();
}

inline Bytes ascii(std::string_view text) {
    return {text.begin(), text.end()};
}

inline Bytes operator+(const Bytes& left, const Bytes& right) {
    Bytes both(left.size() + right.size()); // insert() into `left`: a false -Warray-bounds of GCC's
    std::ranges::copy(right, std::ranges::copy(left, both.begin()).out);
    return both;
}

// `count` bytes of `bytes` from `at`; none if it is shorter than that.
inline Bytes slice(const Bytes& bytes, std::size_t at, std::size_t count) {
    if (bytes.size() < at + count) {
        return {};
    }
    return {bytes.data() + at, bytes.data() + at + count};
}

} // namespace librats::test
