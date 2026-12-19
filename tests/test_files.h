#pragma once

// Files for tests: what a test sets up, looks at and clears away. Paths are UTF-8.

#include "librats/core/bytes.h"
#include "librats/core/result.h"

#include <degitx/sys/file.hpp>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <system_error>

#ifdef _WIN32
#include <share.h>
#endif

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

// A file that cannot be read while this exists; but the superuser can on POSIX.
class Unreadable {
public:
    explicit Unreadable(const std::string& path) : path_(fs_path(path)) {
#ifdef _WIN32
        open_ = ::_wfsopen(path_.c_str(), L"r", _SH_DENYRW);
#else
        std::filesystem::permissions(path_, std::filesystem::perms::none);
#endif
    }
    Unreadable(const Unreadable&) = delete;
    Unreadable& operator=(const Unreadable&) = delete;
    ~Unreadable() {
#ifdef _WIN32
        if (open_ != nullptr) {
            std::fclose(open_);
        }
#else
        std::filesystem::permissions(path_, std::filesystem::perms::owner_all);
#endif
    }

private:
    std::filesystem::path path_;
#ifdef _WIN32
    std::FILE* open_ = nullptr;
#endif
};

} // namespace librats::test
