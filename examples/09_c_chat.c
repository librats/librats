/* 09_c_chat - the chat of 01_chat in plain C, over the C API.
 *
 * rats.h is what every language binding is built on, so this is also where to
 * start when writing one. The order never changes: configure, create, register
 * callbacks and enable subsystems, and only then start.
 *
 *   c_chat <listen_port> [connect_host connect_port]
 *
 *   ./c_chat 9000
 *   ./c_chat 9001 127.0.0.1 9000
 * On one network the address is not needed: the nodes find each other over mDNS.
 * Type a line and it goes to every connected peer. Ctrl-D (EOF) quits.
 */

#include <librats/bindings/rats.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Callbacks run on a thread of the library: keep them short. What they are given
 * is valid only until they return. The last argument of each rats_on_*() comes
 * back as `user`; this program has no use for it. */
static void on_connected(void* user, const char* peer_id) {
    (void)user;
    printf("[+] connected: %.8s\n", peer_id);
}

static void on_disconnected(void* user, const char* peer_id, rats_close_reason_t reason) {
    (void)user;
    printf("[-] disconnected: %.8s (%s)\n", peer_id, rats_close_reason_str(reason));
}

static void on_dial_failed(void* user, const char* address) {
    (void)user;
    printf("[!] could not reach %s\n", address);
}

static void on_chat(void* user, const char* peer_id, const void* data, size_t len) {
    (void)user;
    printf("%.8s: ", peer_id);
    fwrite(data, 1, len, stdout); /* bytes with a length, not a string: no '\0' at the end */
    printf("\n");
}

/* Every call that can fail returns a rats_error_t. The code is for the program,
 * the message, which says what exactly went wrong, for people. */
static int ok(rats_error_t error) {
    if (error == RATS_OK) return 1;
    fprintf(stderr, "%s: %s\n", rats_error_str(error), rats_last_error_message());
    return 0;
}

static int run(rats_t node, int argc, char** argv) {
    char line[1024];

    /* All of this before rats_start(). */
    if (!ok(rats_on_peer_connected(node, on_connected, NULL)) ||
        !ok(rats_on_peer_disconnected(node, on_disconnected, NULL)) ||
        !ok(rats_on_dial_failed(node, on_dial_failed, NULL)) ||
        !ok(rats_on(node, "chat", on_chat, NULL)) ||
        !ok(rats_enable_mdns(node)) ||
        !ok(rats_start(node)))
        return 1;

    printf("node %.8s listening on port %u\n", rats_local_id(node),
           (unsigned)rats_listen_port(node));

    /* Returns at once; on_connected or on_dial_failed says what came of it. */
    if (argc >= 4 && !ok(rats_connect(node, argv[2], (uint16_t)atoi(argv[3])))) return 1;

    printf("type a message and press enter (Ctrl-D to quit)\n");
    while (fgets(line, sizeof line, stdin)) {
        const size_t len = strcspn(line, "\r\n");
        /* The last argument is a lifetime; 0 is an ordinary, reliable message. */
        if (len > 0) ok(rats_broadcast(node, "chat", line, len, 0));
    }
    return 0;
}

int main(int argc, char** argv) {
    rats_config_t config = {0}; /* zero in any field is its default */
    rats_t        node;
    int           result;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <listen_port> [connect_host connect_port]\n", argv[0]);
        return 1;
    }

    /* The library logs to the console until told otherwise, in between the chat. */
    rats_set_log_level(RATS_LOG_ERROR);

    config.protocol    = "librats-c-chat/1.0"; /* only nodes with the same one can connect */
    config.listen_port = (uint16_t)atoi(argv[1]);

    node = rats_create(&config);
    if (!node) {
        fprintf(stderr, "failed to create a node: %s\n", rats_last_error_message());
        return 1;
    }
    result = run(node, argc, argv);
    rats_destroy(node); /* stops it first */
    return result;
}
