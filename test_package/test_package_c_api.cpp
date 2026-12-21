/**
 * Smoke test for a packaged shared library, which offers the C API alone (its C++
 * headers include libdegitx's, which it keeps inside). Compiles against the
 * installed rats.h and resolves a function of each group from the library.
 *
 * Nothing here opens a socket: the node is never started.
 */

#include <librats/bindings/rats.h>

#include <cstdio>

int main() {
    rats_t node = rats_create(nullptr);
    if (node == nullptr) {
        std::fprintf(stderr, "librats: rats_create failed: %s\n", rats_last_error_message());
        return 1;
    }
    if (rats_enable_dht(node, 0, nullptr) != RATS_OK ||
        rats_enable_file_transfer(node, ".") != RATS_OK) {
        std::fprintf(stderr, "librats: enabling a subsystem failed: %s\n",
                     rats_last_error_message());
        rats_destroy(node);
        return 1;
    }
    std::printf("librats %s  peer id: %s  peers: %zu\n", rats_version_string(),
                rats_local_id(node), rats_peer_count(node));
    rats_destroy(node);
    return 0;
}
