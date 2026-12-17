#pragma once

/**
 * @file persistence.h
 * @brief Save/restore the routing table across restarts as JSON.
 *
 * Persists our node id (so our identity is stable) plus the confirmed contacts (a
 * warm set to bootstrap from). The JSON schema is unchanged from earlier releases, so
 * previously saved tables still load (the file is named dht_routing[_v6].json under the
 * data dir; the name is port-independent so an ephemeral node restores on restart).
 */

#include "librats/core/result.h"
#include "librats/dht/id.h"
#include "librats/dht/node_entry.h"

#include <string>
#include <vector>

namespace librats::dht {

// Writes `self` and the confirmed ones of `contacts` to `path`, replacing the file atomically
// (a crash leaves the old table or the new one). The error says what failed.
Status save_routing_table(const std::string& path, const NodeId& self,
                          const std::vector<NodeEntry>& contacts);

// Reads `path` into `self` and `contacts` (restored as confirmed); the outputs are written only
// on success. Errc::not_found when there is no file; Errc::parse_error (saying where) or
// Errc::unsupported (another version) for a file that cannot be used. A contact that cannot be
// used is skipped; a node_id that is not 40 hex digits fails the file.
Status load_routing_table(const std::string& path, NodeId& self, std::vector<NodeEntry>& contacts);

} // namespace librats::dht
