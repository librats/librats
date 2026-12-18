#pragma once

// Addresses for tests, from a literal: make_address("10.0.0.1", 6881).

#include "librats/core/address.h"

#include <cstdint>
#include <string_view>

// A literal that is not a numeric address is a mistake in the test and aborts it.
inline librats::Address make_address(std::string_view ip, std::uint16_t port) {
    return {.ip = librats::IpAddress::parse(ip).value(), .port = port};
}
