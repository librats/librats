#include "librats/wire/frame.h"

#include <degitx/core/endian.hpp>

#include <cstring>

namespace librats::framer {

// ── Outer block ─────────────────────────────────────────────────────────────

void encode_block_header(uint8_t* out, size_t body_size) {
    degitx::write_be(out, static_cast<uint32_t>(body_size));
}

void encode_block(Bytes& out, ByteView body) {
    const size_t at = out.size();
    out.resize(at + kLengthPrefixSize + body.size());

    uint8_t* p = out.data() + at;
    encode_block_header(p, body.size());
    if (!body.empty()) {
        std::memcpy(p + kLengthPrefixSize, body.data(), body.size());
    }
}

Block try_take_block(const uint8_t* data, size_t size) {
    Block out;
    if (size < kLengthPrefixSize) {
        out.status = Block::Incomplete;
        return out;
    }

    const auto len = degitx::read_be<uint32_t>(data);
    if (len > kMaxBlockSize) {
        out.status = Block::Error;
        return out;
    }

    const size_t total = kLengthPrefixSize + len;
    out.needed = total; // the prefix is in: we now know the whole block's size
    if (size < total) {
        out.status = Block::Incomplete;
        return out;
    }

    out.status = Block::Ok;
    out.consumed = total;
    out.body = ByteView(data + kLengthPrefixSize, len);
    return out;
}

// ── Inner message ───────────────────────────────────────────────────────────

void encode_header(uint8_t* out, FrameHeader header) {
    out[0] = static_cast<uint8_t>(header.type);
    out[1] = header.flags;
    degitx::write_be<uint16_t>(out + 2, header.channel);
}

void encode_message(Bytes& out, FrameHeader header, ByteView payload) {
    const size_t at = out.size();
    out.resize(at + kHeaderSize + payload.size());

    uint8_t* p = out.data() + at;
    encode_header(p, header);
    if (!payload.empty()) {
        std::memcpy(p + kHeaderSize, payload.data(), payload.size());
    }
}

Message parse_message(ByteView inner) {
    Message out;
    if (inner.size() < kHeaderSize) {
        return out; // ok stays false
    }

    const uint8_t* p = inner.data();
    out.frame.header.type = static_cast<MessageType>(p[0]);
    out.frame.header.flags = p[1];
    out.frame.header.channel = degitx::read_be<uint16_t>(p + 2);
    out.frame.payload = ByteView(p + kHeaderSize, inner.size() - kHeaderSize);
    out.ok = true;
    return out;
}

} // namespace librats::framer
