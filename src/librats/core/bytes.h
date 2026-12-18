#pragma once

/**
 * @file bytes.h
 * @brief Lightweight byte container aliases and a non-owning byte view.
 *
 * `ByteView` is a std::span<const uint8_t> that a std::string converts to as
 * well, so text can be sent as it is: a cheap (pointer, length) pair used to pass
 * payloads around without copying. It does
 * NOT own its storage — the referenced bytes must outlive the view. On the
 * receive path views point straight into the connection's ReceiveBuffer and are
 * only valid until the buffer is consumed.
 *
 * librats reads and writes bytes as uint8_t, libdegitx's buffers and sockets as
 * std::byte: ByteView::as_bytes() and to_uint8() are the two ways across.
 */

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace librats {

using Bytes = std::vector<uint8_t>;

/// Non-owning view over a contiguous run of bytes.
class ByteView {
public:
    constexpr ByteView() = default;
    constexpr ByteView(const uint8_t* data, size_t size) : data_(data), size_(size) {}
    ByteView(const Bytes& b) : data_(b.data()), size_(b.size()) {}
    ByteView(const std::string& s)
        : data_(reinterpret_cast<const uint8_t*>(s.data())), size_(s.size()) {}

    const uint8_t* data()  const noexcept { return data_; }
    size_t         size()  const noexcept { return size_; }
    bool           empty() const noexcept { return size_ == 0; }

    const uint8_t* begin() const noexcept { return data_; }
    const uint8_t* end()   const noexcept { return data_ + size_; }

    Bytes to_bytes() const { return Bytes(data_, data_ + size_); }
    /// The same bytes as libdegitx takes them.
    std::span<const std::byte> as_bytes() const noexcept {
        return std::as_bytes(std::span<const uint8_t>(data_, size_));
    }

private:
    const uint8_t* data_ = nullptr;
    size_t         size_ = 0;
};

/// libdegitx's bytes as librats reads them: the same memory, seen as uint8_t.
inline ByteView to_uint8(std::span<const std::byte> bytes) noexcept {
    return {reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()};
}
inline std::span<uint8_t> to_uint8(std::span<std::byte> bytes) noexcept {
    return {reinterpret_cast<uint8_t*>(bytes.data()), bytes.size()};
}

} // namespace librats
