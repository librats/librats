#pragma once

// Files for tests: what a test sets up, looks at and clears away. Paths are UTF-8.

#include "librats/core/bytes.h"
#include "librats/core/result.h"

#include <degitx/sys/file.hpp>

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <system_error>

namespace librats::test {

inline std::filesystem::path fs_path(std::string_view utf8) {
    return {std::u8string(utf8.begin(), utf8.end())};
}

inline Status write_file(const std::string& path, std::span<const std::uint8_t> bytes) {
    return degitx::sys::write_file(path,
                                   {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
}

// The whole file; empty if it cannot be read.
inline Bytes read_file(const std::string& path) {
    return ByteView(degitx::sys::read_file(path).value_or("")).to_bytes();
}

inline bool exists(const std::string& path) {
    return degitx::sys::file_info(path).has_value();
}

// A file, or a directory with all that is in it; nothing there is fine.
inline void remove(const std::string& path) {
    std::error_code error;
    std::filesystem::remove_all(fs_path(path), error);
}

} // namespace librats::test
