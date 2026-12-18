#pragma once

// ─────────────────────────────────────────────────────────────────────────────
//  stable_krpc.h — KRPC encoding and decoding as librats shipped them before
//  step 1.8: KrpcProtocol::encode_message / decode_message over the BencodeValue
//  tree (baseline/stable_bencode.h). Copied from src/librats/dht/krpc.cpp at
//  600ed46 into `namespace librats_stable`, minus the log lines on the error
//  paths. Same KrpcMessage as today (the struct did not change), so the two
//  decoders are compared on identical output.
//
//  Do not "fix" anything in here: it must behave like the code that shipped.
// ─────────────────────────────────────────────────────────────────────────────

#include "librats/dht/krpc.h"

#include <cstdint>
#include <memory>
#include <vector>

namespace librats_stable {

std::vector<std::uint8_t> krpc_encode(const librats::KrpcMessage& message);
std::unique_ptr<librats::KrpcMessage> krpc_decode(const std::vector<std::uint8_t>& data);

} // namespace librats_stable
