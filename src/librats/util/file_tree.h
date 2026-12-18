#pragma once

// The files under a directory, for what is sent or published as a whole: a directory transfer, a
// torrent.

#include "librats/core/result.h"

#include <cstdint>
#include <string>
#include <vector>

namespace librats {

struct TreeFile {
    std::string relative_path; // from the directory, separated by '/' on every system
    std::string path;          // where to open it
    std::uint64_t size = 0;
};

// Every file under `directory`, in an order that depends on the names alone. Fails if any part of
// the tree cannot be read: an incomplete list would pass for the whole directory.
//
// A link to a file counts as that file. A link to a directory is not followed, since it may lead
// back to where it stands; that, a link to nothing, and what is neither a file nor a directory are
// left out with a warning in the log.
[[nodiscard]] Result<std::vector<TreeFile>> list_files(const std::string& directory);

} // namespace librats
