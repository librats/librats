#include "librats/core/socket.h"
#include "librats/util/network_utils.h"
#include "librats/core/log.h"
#include <iostream>
#include <cstring>
#include <mutex>
#include <thread>
#include <chrono>
#ifndef _WIN32
    #include <fcntl.h>          // for O_NONBLOCK
    #include <errno.h>          // for errno
    #include <sys/uio.h>        // for iovec (send_vectored)
    #include <limits.h>         // for IOV_MAX (send_vectored)
    #include <netinet/in.h>     // for IPPROTO_TCP (set_tcp_nodelay)
    #include <netinet/tcp.h>    // for TCP_NODELAY
    // macOS/BSD have no MSG_NOSIGNAL; they suppress SIGPIPE with the SO_NOSIGPIPE
    // socket option instead, which suppress_sigpipe() sets on every TCP socket we
    // send on — so sending with no flag is the right fallback there.
    #ifndef MSG_NOSIGNAL
        #define MSG_NOSIGNAL 0
    #endif
#endif

// On Windows, SIO_UDP_CONNRESET lives in <mstcpip.h>, which mingw doesn't always pull
// in via <winsock2.h>. Define it from its well-known control code as a fallback.
#if defined(_WIN32) && !defined(SIO_UDP_CONNRESET)
    #define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

// Socket module logging macros

namespace librats {

// ── Internal helpers ────────────────────────────────────────────────────────

static bool validate_port(int port) {
    if (port < 0 || port > 65535) {
        DEGITX_LOG_ERROR(kLogSocket, "Invalid port number: {} (must be 0-65535)", port);
        return false;
    }
    return true;
}

static int get_last_socket_error() {
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

static std::string socket_error_string(int error) {
#ifdef _WIN32
    return std::to_string(error);
#else
    return strerror(error);
#endif
}

static void set_last_socket_error(int error) {
#ifdef _WIN32
    WSASetLastError(error);
#else
    errno = error;
#endif
}

/*
 * Put a failing socket back in the caller's hands with the error that actually
 * caused it. close_socket() is a syscall like any other and overwrites errno on
 * its way out, so a factory that cleans up before returning would otherwise hand
 * the caller the close()'s error — or a stale success.
 */
static socket_t fail_socket(socket_t socket, int error) {
    close_socket(socket);
    set_last_socket_error(error);
    return RATS_INVALID_SOCKET;
}

bool last_error_was_port_unavailable() {
#ifdef _WIN32
    /*
     * WSAEACCES from a bind is not "denied" in the POSIX sense: it is how
     * Windows reports a port inside a reserved range — the blocks Hyper-V,
     * WinNAT and WSL2 carve out of the ephemeral range, or a port another
     * process holds with SO_EXCLUSIVEADDRUSE. Like a clash, it is answered by
     * moving to another port, and it has to be, because the TCP and UDP
     * exclusion ranges are separate: a stream socket lands on a port the
     * matching datagram bind is then refused.
     */
    const int error = get_last_socket_error();
    return error == WSAEADDRINUSE || error == WSAEACCES;
#else
    // No POSIX counterpart worth adding: EACCES there means a privileged port,
    // which the next few ports up would be refused for just the same.
    return get_last_socket_error() == EADDRINUSE;
#endif
}

Error last_socket_error() {
#ifdef _WIN32
    return Error::from_win32(static_cast<uint32_t>(get_last_socket_error()));
#else
    return Error::from_errno(get_last_socket_error());
#endif
}

void suppress_sigpipe(socket_t socket) {
#ifdef SO_NOSIGPIPE
    int on = 1;
    if (setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE,
                   reinterpret_cast<const char*>(&on), sizeof(on)) != 0) {
        DEGITX_LOG_WARN(kLogSocket, "Failed to set SO_NOSIGPIPE on socket {}: {}", socket,
                        socket_error_string(get_last_socket_error()));
    }
#else
    (void)socket;
#endif
}

// Extract sender peer info from sockaddr_storage (shared by UDP receive).
// IpAddress::from_sockaddr copies the raw address bytes (and unwraps IPv4-mapped
// IPv6) with no textual round-trip; an unknown family yields an unspecified peer.
static void extract_sender_peer(const sockaddr_storage& sender_addr, Address& peer) {
    const auto* sa = reinterpret_cast<const sockaddr*>(&sender_addr);
    if (auto ip = IpAddress::from_sockaddr(sa)) {
        peer.ip = *ip;
        peer.port = (sender_addr.ss_family == AF_INET)
                        ? ntohs(reinterpret_cast<const sockaddr_in*>(&sender_addr)->sin_port)
                        : ntohs(reinterpret_cast<const sockaddr_in6*>(&sender_addr)->sin6_port);
    } else {
        peer = Address{};
    }
}

// ── Static TCP client helpers (IPv4 / IPv6) ─────────────────────────────────

static socket_t create_tcp_client_v4(const std::string& host, int port, int timeout_ms) {
    DEGITX_LOG_DEBUG(kLogSocket, "Creating TCP client socket (IPv4) for {}:{}", host, port);

    socket_t client_socket = socket(AF_INET, SOCK_STREAM, 0);
    if (client_socket == RATS_INVALID_SOCKET) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to create IPv4 client socket");
        return RATS_INVALID_SOCKET;
    }
    suppress_sigpipe(client_socket);

    sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(static_cast<uint16_t>(port));

    std::string resolved_ip = network_utils::resolve_hostname(host);
    if (resolved_ip.empty()) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to resolve hostname: {}", host);
        close_socket(client_socket);
        return RATS_INVALID_SOCKET;
    }

    if (inet_pton(AF_INET, resolved_ip.c_str(), &server_addr.sin_addr) <= 0) {
        DEGITX_LOG_ERROR(kLogSocket, "Invalid address: {}", resolved_ip);
        close_socket(client_socket);
        return RATS_INVALID_SOCKET;
    }

    DEGITX_LOG_DEBUG(kLogSocket, "Connecting to {}:{}", resolved_ip, port);
    bool ok;
    if (timeout_ms > 0) {
        ok = connect_with_timeout(client_socket, reinterpret_cast<sockaddr*>(&server_addr),
                                  sizeof(server_addr), timeout_ms);
    } else {
        ok = (connect(client_socket, reinterpret_cast<sockaddr*>(&server_addr),
                      sizeof(server_addr)) != RATS_SOCKET_ERROR);
    }

    if (!ok) {
        DEGITX_LOG_DEBUG(kLogSocket, "Connection to {}:{} failed", resolved_ip, port);
        close_socket(client_socket);
        return RATS_INVALID_SOCKET;
    }

    DEGITX_LOG_DEBUG(kLogSocket, "Successfully connected to {}:{}", resolved_ip, port);
    return client_socket;
}

static socket_t create_tcp_client_v6(const std::string& host, int port, int timeout_ms) {
    DEGITX_LOG_DEBUG(kLogSocket, "Creating TCP client socket (IPv6) for {}:{}", host, port);

    socket_t client_socket = socket(AF_INET6, SOCK_STREAM, 0);
    if (client_socket == RATS_INVALID_SOCKET) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to create IPv6 client socket");
        return RATS_INVALID_SOCKET;
    }
    suppress_sigpipe(client_socket);

    sockaddr_in6 server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin6_family = AF_INET6;
    server_addr.sin6_port = htons(static_cast<uint16_t>(port));

    std::string resolved_ip = network_utils::resolve_hostname_v6(host);
    if (resolved_ip.empty()) {
        DEGITX_LOG_DEBUG(kLogSocket, "Failed to resolve hostname to IPv6: {}", host);
        close_socket(client_socket);
        return RATS_INVALID_SOCKET;
    }

    if (inet_pton(AF_INET6, resolved_ip.c_str(), &server_addr.sin6_addr) <= 0) {
        DEGITX_LOG_ERROR(kLogSocket, "Invalid IPv6 address: {}", resolved_ip);
        close_socket(client_socket);
        return RATS_INVALID_SOCKET;
    }

    DEGITX_LOG_DEBUG(kLogSocket, "Connecting to IPv6 {}:{}", resolved_ip, port);
    bool ok;
    if (timeout_ms > 0) {
        ok = connect_with_timeout(client_socket, reinterpret_cast<sockaddr*>(&server_addr),
                                  sizeof(server_addr), timeout_ms);
    } else {
        ok = (connect(client_socket, reinterpret_cast<sockaddr*>(&server_addr),
                      sizeof(server_addr)) != RATS_SOCKET_ERROR);
    }

    if (!ok) {
        DEGITX_LOG_DEBUG(kLogSocket, "Connection to IPv6 {}:{} failed", resolved_ip, port);
        close_socket(client_socket);
        return RATS_INVALID_SOCKET;
    }

    DEGITX_LOG_DEBUG(kLogSocket, "Successfully connected to IPv6 {}:{}", resolved_ip, port);
    return client_socket;
}

// ── Socket Library Initialization ───────────────────────────────────────────

static bool socket_library_initialized = false;
static std::mutex socket_init_mutex;

bool init_socket_library() {
    std::lock_guard<std::mutex> lock(socket_init_mutex);

    if (socket_library_initialized) {
        return true;
    }

#ifdef _WIN32
    WSADATA wsaData;
    int result = WSAStartup(MAKEWORD(2, 2), &wsaData);
    if (result != 0) {
        DEGITX_LOG_ERROR(kLogSocket, "WSAStartup failed: {}", result);
        return false;
    }
    DEGITX_LOG_DEBUG(kLogSocket, "Windows Socket API initialized");
#endif

    socket_library_initialized = true;
    DEGITX_LOG_DEBUG(kLogSocket, "Socket library initialized");
    return true;
}

void cleanup_socket_library() {
    std::lock_guard<std::mutex> lock(socket_init_mutex);

    if (!socket_library_initialized) {
        return;
    }

#ifdef _WIN32
    WSACleanup();
    DEGITX_LOG_DEBUG(kLogSocket, "Windows Socket API cleaned up");
#endif

    socket_library_initialized = false;
    DEGITX_LOG_DEBUG(kLogSocket, "Socket library cleaned up");
}

// ── connect_with_timeout ────────────────────────────────────────────────────

bool connect_with_timeout(socket_t socket, struct sockaddr* addr, socklen_t addr_len, int timeout_ms) {
    if (!set_socket_nonblocking(socket)) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to set socket to non-blocking mode for timeout "
                         "connection");
        return false;
    }

    int result = connect(socket, addr, addr_len);
    if (result == 0) {
        DEGITX_LOG_DEBUG(kLogSocket, "Connection succeeded immediately");
        return true;
    }

#ifdef _WIN32
    int error = WSAGetLastError();
    if (error != WSAEWOULDBLOCK) {
        DEGITX_LOG_ERROR(kLogSocket, "Connect failed immediately with error: {}", error);
        return false;
    }
#else
    int error = errno;
    if (error != EINPROGRESS) {
        DEGITX_LOG_ERROR(kLogSocket, "Connect failed immediately with error: {}", strerror(error));
        return false;
    }
#endif

    fd_set write_fds, error_fds;
    FD_ZERO(&write_fds);
    FD_ZERO(&error_fds);
    FD_SET(socket, &write_fds);
    FD_SET(socket, &error_fds);

    struct timeval timeout;
    timeout.tv_sec = timeout_ms / 1000;
    timeout.tv_usec = (timeout_ms % 1000) * 1000;

    DEGITX_LOG_DEBUG(kLogSocket, "Waiting for connection with timeout {}ms", timeout_ms);
#ifdef _WIN32
    const int nfds = 0;  // ignored by Winsock
#else
    const int nfds = socket + 1;
#endif
    int select_result = select(nfds, nullptr, &write_fds, &error_fds, &timeout);

    if (select_result == 0) {
        DEGITX_LOG_DEBUG(kLogSocket, "Connection timeout after {}ms", timeout_ms);
        return false;
    } else if (select_result < 0) {
        DEGITX_LOG_ERROR(kLogSocket, "Select error during connect: {}",
                         socket_error_string(get_last_socket_error()));
        return false;
    }

    if (FD_ISSET(socket, &error_fds)) {
        DEGITX_LOG_DEBUG(kLogSocket, "Connection failed (error detected)");
        return false;
    }

    if (FD_ISSET(socket, &write_fds)) {
        int sock_error;
        socklen_t len = sizeof(sock_error);
        if (getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&sock_error), &len) < 0) {
            DEGITX_LOG_ERROR(kLogSocket, "Failed to get socket error status");
            return false;
        }

        if (sock_error != 0) {
            DEGITX_LOG_ERROR(kLogSocket, "Connection failed with error: {}",
                             socket_error_string(sock_error));
            return false;
        }

        if (!set_socket_blocking(socket)) {
            DEGITX_LOG_WARN(kLogSocket, "Failed to restore socket to blocking mode after "
                            "connection");
        }

        DEGITX_LOG_DEBUG(kLogSocket, "Connection succeeded within timeout");
        return true;
    }

    DEGITX_LOG_ERROR(kLogSocket, "Unexpected select result state");
    return false;
}

// ── Non-blocking connect (reactor-driven) ───────────────────────────────────

static socket_t tcp_connect_start_family(int family, const std::string& resolved_ip, int port) {
    socket_t s = socket(family, SOCK_STREAM, 0);
    if (s == RATS_INVALID_SOCKET) return RATS_INVALID_SOCKET;
    suppress_sigpipe(s);

    if (!set_socket_nonblocking(s)) {
        close_socket(s);
        return RATS_INVALID_SOCKET;
    }

    sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    socklen_t addr_len = 0;

    if (family == AF_INET) {
        auto* a = reinterpret_cast<sockaddr_in*>(&ss);
        a->sin_family = AF_INET;
        a->sin_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET, resolved_ip.c_str(), &a->sin_addr) <= 0) {
            close_socket(s);
            return RATS_INVALID_SOCKET;
        }
        addr_len = sizeof(sockaddr_in);
    } else {
        auto* a = reinterpret_cast<sockaddr_in6*>(&ss);
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET6, resolved_ip.c_str(), &a->sin6_addr) <= 0) {
            close_socket(s);
            return RATS_INVALID_SOCKET;
        }
        addr_len = sizeof(sockaddr_in6);
    }

    int r = connect(s, reinterpret_cast<sockaddr*>(&ss), addr_len);
    if (r == 0) {
        return s;  // Connected synchronously (common on loopback).
    }
#ifdef _WIN32
    int e = WSAGetLastError();
    if (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS) return s;  // In progress.
#else
    if (errno == EINPROGRESS) return s;  // In progress.
#endif
    DEGITX_LOG_DEBUG(kLogSocket, "Non-blocking connect to {}:{} failed to start", resolved_ip,
                     port);
    close_socket(s);
    return RATS_INVALID_SOCKET;
}

socket_t tcp_connect_start(const std::string& host, int port) {
    if (!validate_port(port)) return RATS_INVALID_SOCKET;

    // Prefer IPv6, fall back to IPv4 — same precedence as create_tcp_client().
    // Note: fallback happens at *resolution* time; a v6 address that resolves
    // but fails asynchronously surfaces later as ConnectFailed (happy-eyeballs
    // sequencing belongs in the higher-level dialer).
    std::string ip6 = network_utils::resolve_hostname_v6(host);
    if (!ip6.empty()) {
        socket_t s = tcp_connect_start_family(AF_INET6, ip6, port);
        if (is_valid_socket(s)) return s;
    }

    std::string ip4 = network_utils::resolve_hostname(host);
    if (!ip4.empty()) {
        socket_t s = tcp_connect_start_family(AF_INET, ip4, port);
        if (is_valid_socket(s)) return s;
    }

    return RATS_INVALID_SOCKET;
}

int tcp_connect_result(socket_t socket) {
    int err = 0;
    socklen_t len = sizeof(err);
    if (getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) != 0) {
#ifdef _WIN32
        return WSAGetLastError();
#else
        return errno;
#endif
    }
    return err;  // 0 == connected
}

// ── TCP Socket Functions ────────────────────────────────────────────────────

socket_t create_tcp_client(const std::string& host, int port, int timeout_ms) {
    if (!validate_port(port)) return RATS_INVALID_SOCKET;

    DEGITX_LOG_DEBUG(kLogSocket, "Creating TCP client socket (dual stack) for {}:{}", host, port);

    // Try IPv6 first
    socket_t client_socket = create_tcp_client_v6(host, port, timeout_ms);
    if (client_socket != RATS_INVALID_SOCKET) {
        DEGITX_LOG_DEBUG(kLogSocket, "Successfully connected using IPv6");
        return client_socket;
    }

    // Fall back to IPv4
    DEGITX_LOG_DEBUG(kLogSocket, "IPv6 connection failed, trying IPv4");
    client_socket = create_tcp_client_v4(host, port, timeout_ms);
    if (client_socket != RATS_INVALID_SOCKET) {
        DEGITX_LOG_DEBUG(kLogSocket, "Successfully connected using IPv4");
        return client_socket;
    }

    DEGITX_LOG_DEBUG(kLogSocket, "Failed to connect using both IPv6 and IPv4");
    return RATS_INVALID_SOCKET;
}

socket_t create_tcp_server(int port, int backlog, const std::string& bind_address, AddressFamily af) {
    if (!validate_port(port)) return RATS_INVALID_SOCKET;

    const char* af_label = (af == AddressFamily::IPv4) ? "IPv4" :
                           (af == AddressFamily::IPv6) ? "IPv6" : "dual stack";
    DEGITX_LOG_DEBUG(kLogSocket, "Creating TCP server socket ({}) on port {}{}", af_label, port,
                     (bind_address.empty() ? "" : " bound to " + bind_address));

    int family = (af == AddressFamily::IPv4) ? AF_INET : AF_INET6;

    socket_t server_socket = socket(family, SOCK_STREAM, 0);
    if (server_socket == RATS_INVALID_SOCKET) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to create {} server socket (error: {})", af_label,
                         socket_error_string(get_last_socket_error()));
        return RATS_INVALID_SOCKET;
    }

    // Reuse the address, so a listener can come back on its port while the
    // connections it accepted wait out TIME_WAIT — but not on Windows, where the
    // option means something else: a bind with it succeeds on a port another
    // socket of the same user is still listening on, and the two then split the
    // incoming connections. Windows needs no option to bind over TIME_WAIT, and
    // without it a taken port fails with WSAEADDRINUSE as it does everywhere else.
#ifndef _WIN32
    int opt = 1;
    if (setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR,
                   reinterpret_cast<char*>(&opt), sizeof(opt)) == RATS_SOCKET_ERROR) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to set {} socket options (error: {})", af_label,
                         socket_error_string(get_last_socket_error()));
        close_socket(server_socket);
        return RATS_INVALID_SOCKET;
    }
#endif

    // For IPv6/DualStack sockets, configure IPV6_V6ONLY
    if (family == AF_INET6) {
        int ipv6_only = (af == AddressFamily::IPv6) ? 1 : 0;
        if (setsockopt(server_socket, IPPROTO_IPV6, IPV6_V6ONLY,
                       reinterpret_cast<char*>(&ipv6_only), sizeof(ipv6_only)) == RATS_SOCKET_ERROR) {
            if (af == AddressFamily::DualStack) {
                DEGITX_LOG_WARN(kLogSocket, "Failed to disable IPv6-only mode, will be IPv6 only "
                                "(error: {})",
                                socket_error_string(get_last_socket_error()));
            }
        }
    }

    // Bind
    if (family == AF_INET) {
        sockaddr_in server_addr;
        memset(&server_addr, 0, sizeof(server_addr));
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(static_cast<uint16_t>(port));

        if (bind_address.empty()) {
            server_addr.sin_addr.s_addr = INADDR_ANY;
        } else {
            if (inet_pton(AF_INET, bind_address.c_str(), &server_addr.sin_addr) != 1) {
                DEGITX_LOG_ERROR(kLogSocket, "Invalid IPv4 bind address: {}", bind_address);
                close_socket(server_socket);
                return RATS_INVALID_SOCKET;
            }
        }

        if (bind(server_socket, reinterpret_cast<sockaddr*>(&server_addr),
                 sizeof(server_addr)) == RATS_SOCKET_ERROR) {
            const int error = get_last_socket_error();
            DEGITX_LOG_ERROR(kLogSocket, "Failed to bind {} server socket to port {} (error: {})",
                             af_label, port, socket_error_string(error));
            return fail_socket(server_socket, error);
        }
    } else {
        sockaddr_in6 server_addr;
        memset(&server_addr, 0, sizeof(server_addr));
        server_addr.sin6_family = AF_INET6;
        server_addr.sin6_port = htons(static_cast<uint16_t>(port));

        if (bind_address.empty()) {
            server_addr.sin6_addr = in6addr_any;
        } else {
            if (inet_pton(AF_INET6, bind_address.c_str(), &server_addr.sin6_addr) != 1) {
                DEGITX_LOG_ERROR(kLogSocket, "Invalid IPv6 bind address: {}", bind_address);
                close_socket(server_socket);
                return RATS_INVALID_SOCKET;
            }
        }

        if (bind(server_socket, reinterpret_cast<sockaddr*>(&server_addr),
                 sizeof(server_addr)) == RATS_SOCKET_ERROR) {
            const int error = get_last_socket_error();
            DEGITX_LOG_ERROR(kLogSocket, "Failed to bind {} server socket to port {} (error: {})",
                             af_label, port, socket_error_string(error));
            return fail_socket(server_socket, error);
        }
    }

    if (listen(server_socket, backlog) == RATS_SOCKET_ERROR) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to listen on {} server socket (error: {})", af_label,
                         socket_error_string(get_last_socket_error()));
        close_socket(server_socket);
        return RATS_INVALID_SOCKET;
    }

    DEGITX_LOG_DEBUG(kLogSocket, "{} server listening on port {} (backlog: {})", af_label, port,
                     backlog);
    return server_socket;
}

socket_t accept_client(socket_t server_socket) {
    sockaddr_storage client_addr;
    socklen_t client_addr_len = sizeof(client_addr);

    socket_t client_socket = accept(server_socket, reinterpret_cast<sockaddr*>(&client_addr), &client_addr_len);
    if (client_socket == RATS_INVALID_SOCKET) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to accept client connection");
        return RATS_INVALID_SOCKET;
    }
    suppress_sigpipe(client_socket);

    if (client_addr.ss_family == AF_INET) {
        char client_ip[INET_ADDRSTRLEN];
        auto* addr_in = reinterpret_cast<sockaddr_in*>(&client_addr);
        inet_ntop(AF_INET, &addr_in->sin_addr, client_ip, INET_ADDRSTRLEN);
        DEGITX_LOG_DEBUG(kLogSocket, "Client connected from {}:{}", client_ip,
                         ntohs(addr_in->sin_port));
    } else if (client_addr.ss_family == AF_INET6) {
        char client_ip[INET6_ADDRSTRLEN];
        auto* addr_in6 = reinterpret_cast<sockaddr_in6*>(&client_addr);
        inet_ntop(AF_INET6, &addr_in6->sin6_addr, client_ip, INET6_ADDRSTRLEN);
        DEGITX_LOG_DEBUG(kLogSocket, "Client connected from IPv6 [{}]:{}", client_ip,
                         ntohs(addr_in6->sin6_port));
    } else {
        DEGITX_LOG_DEBUG(kLogSocket, "Client connected from unknown address family");
    }

    return client_socket;
}

std::string get_peer_address(socket_t socket) {
    sockaddr_storage peer_addr;
    socklen_t peer_addr_len = sizeof(peer_addr);

    if (getpeername(socket, reinterpret_cast<sockaddr*>(&peer_addr), &peer_addr_len) == RATS_SOCKET_ERROR) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to get peer address for socket {}", socket);
        return "";
    }

    std::string peer_ip;
    uint16_t peer_port = 0;

    if (peer_addr.ss_family == AF_INET) {
        char ip_str[INET_ADDRSTRLEN];
        auto* addr_in = reinterpret_cast<sockaddr_in*>(&peer_addr);
        inet_ntop(AF_INET, &addr_in->sin_addr, ip_str, INET_ADDRSTRLEN);
        peer_ip = ip_str;
        peer_port = ntohs(addr_in->sin_port);
    } else if (peer_addr.ss_family == AF_INET6) {
        char ip_str[INET6_ADDRSTRLEN];
        auto* addr_in6 = reinterpret_cast<sockaddr_in6*>(&peer_addr);
        inet_ntop(AF_INET6, &addr_in6->sin6_addr, ip_str, INET6_ADDRSTRLEN);
        peer_ip = ip_str;
        peer_port = ntohs(addr_in6->sin6_port);
    } else {
        DEGITX_LOG_ERROR(kLogSocket, "Unknown address family for socket {}", socket);
        return "";
    }

    return peer_ip + ":" + std::to_string(peer_port);
}

std::optional<Address> get_peer_endpoint(socket_t socket) {
    sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    if (getpeername(socket, reinterpret_cast<sockaddr*>(&ss), &len) == RATS_SOCKET_ERROR)
        return std::nullopt;
    auto ip = IpAddress::from_sockaddr(reinterpret_cast<sockaddr*>(&ss));
    if (!ip) return std::nullopt;
    const uint16_t port = (ss.ss_family == AF_INET)
                              ? ntohs(reinterpret_cast<sockaddr_in*>(&ss)->sin_port)
                              : ntohs(reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port);
    return Address{*ip, port};
}

std::ptrdiff_t send_vectored(socket_t socket, std::span<const degitx::net::ConstBuffer> slices) {
    size_t count = (std::min)(slices.size(), kMaxSendSlices);
    if (count == 0) return 0;
#if !defined(_WIN32) && defined(IOV_MAX)
    // sendmsg() rejects an iovec longer than IOV_MAX with EINVAL — which the callers
    // read as "the peer is gone" and would close a perfectly healthy connection over.
    // POSIX only guarantees 16 (Linux and macOS allow 1024), so clamp rather than
    // trust kMaxSendSlices to be under every platform's limit. The slices that don't
    // fit are not lost: they go out on the next round of the caller's flush loop.
    if (count > static_cast<size_t>(IOV_MAX)) count = static_cast<size_t>(IOV_MAX);
#endif

#ifdef _WIN32
    WSABUF bufs[kMaxSendSlices];
    for (size_t i = 0; i < count; ++i) {
        bufs[i].buf = reinterpret_cast<CHAR*>(const_cast<std::byte*>(slices[i].data()));
        bufs[i].len = static_cast<ULONG>(slices[i].size());
    }
    DWORD sent = 0;
    if (WSASend(socket, bufs, static_cast<DWORD>(count), &sent, 0, nullptr, nullptr) == SOCKET_ERROR) {
        return -1;
    }
    return static_cast<std::ptrdiff_t>(sent);
#else
    struct iovec iov[kMaxSendSlices];
    for (size_t i = 0; i < count; ++i) {
        iov[i].iov_base = const_cast<std::byte*>(slices[i].data());
        iov[i].iov_len  = slices[i].size();
    }
    struct msghdr msg = {};
    msg.msg_iov    = iov;
    msg.msg_iovlen = static_cast<decltype(msg.msg_iovlen)>(count);
    // MSG_NOSIGNAL keeps a peer that hung up from killing the process with SIGPIPE.
    // It doesn't exist on macOS/BSD (they use SO_NOSIGPIPE on the socket instead),
    // where the fallback below makes this a plain sendmsg().
    return ::sendmsg(socket, &msg, MSG_NOSIGNAL);
#endif
}

int send_tcp_data(socket_t socket, const std::vector<uint8_t>& data) {
    DEGITX_LOG_DEBUG(kLogSocket, "Sending {} bytes to TCP socket {}", data.size(), socket);

    size_t total_sent = 0;
    const char* buffer = reinterpret_cast<const char*>(data.data());
    size_t remaining = data.size();

    while (remaining > 0) {
#ifdef _WIN32
        const auto bytes_sent = send(socket, buffer + total_sent, socket_io_length(remaining), 0);
#else
        const auto bytes_sent = send(socket, buffer + total_sent, remaining, MSG_NOSIGNAL);
#endif
        if (bytes_sent == RATS_SOCKET_ERROR) {
            int error = get_last_socket_error();
#ifdef _WIN32
            if (error == WSAEWOULDBLOCK) { continue; }
#else
            if (error == EAGAIN || error == EWOULDBLOCK) { continue; }
            if (error == EPIPE || error == ECONNRESET || error == ENOTCONN) {
                DEGITX_LOG_DEBUG(kLogSocket, "Connection closed during send to socket {} (error: "
                                 "{})", socket, strerror(error));
                return -1;
            }
#endif
            DEGITX_LOG_ERROR(kLogSocket, "Failed to send TCP data to socket {} (error: {})",
                             socket, socket_error_string(error));
            return -1;
        }

        if (bytes_sent == 0) {
            DEGITX_LOG_ERROR(kLogSocket, "Connection closed by peer during send on socket {}",
                             socket);
            return -1;
        }

        total_sent += static_cast<size_t>(bytes_sent);
        remaining -= static_cast<size_t>(bytes_sent);
        DEGITX_LOG_DEBUG(kLogSocket, "Sent {} bytes, {} remaining", bytes_sent, remaining);
    }

    DEGITX_LOG_DEBUG(kLogSocket, "Successfully sent all {} bytes to TCP socket {}", total_sent,
                     socket);
    return static_cast<int>(total_sent);
}

std::vector<uint8_t> receive_tcp_data(socket_t socket, size_t buffer_size, int timeout_ms,
                                      socket_t interrupt_fd, TcpRecvStatus* status) {
    auto report = [status](TcpRecvStatus s) { if (status) *status = s; };
    report(TcpRecvStatus::Data);

    if (buffer_size == 0) {
        buffer_size = 1024;
    }

    // Wait for readability first whenever a deadline or an interrupt socket is in
    // play. Without one of those this falls straight through to a plain blocking
    // recv(), which is what every legacy caller expects.
    const bool have_interrupt = is_valid_socket(interrupt_fd);
    if (timeout_ms >= 0 || have_interrupt) {
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(socket, &read_fds);
        socket_t maxfd = socket;
        if (have_interrupt) {
            FD_SET(interrupt_fd, &read_fds);
            if (interrupt_fd > maxfd) maxfd = interrupt_fd;
        }

        struct timeval timeout;
        struct timeval* ptimeout = nullptr; // timeout_ms < 0 => block until readable
        if (timeout_ms >= 0) {
            timeout.tv_sec = timeout_ms / 1000;
            timeout.tv_usec = (timeout_ms % 1000) * 1000;
            ptimeout = &timeout;
        }

        int result = select(static_cast<int>(maxfd) + 1, &read_fds, nullptr, nullptr, ptimeout);
        if (result == 0) {
            report(TcpRecvStatus::Timeout);
            return {};
        }
        if (result < 0) {
            const int error = get_last_socket_error();
#ifndef _WIN32
            // A signal cut the wait short; nothing is wrong with the socket. Same
            // classification as receive_udp_data(): report "nothing arrived" and let
            // the caller re-check its own deadline instead of declaring failure.
            if (error == EINTR) { report(TcpRecvStatus::Timeout); return {}; }
#endif
            DEGITX_LOG_ERROR(kLogSocket, "Select error while waiting for TCP data on socket {}: {}",
                             socket, socket_error_string(error));
            report(TcpRecvStatus::Error);
            return {};
        }
        // Prefer real data: if bytes arrived alongside a wakeup, take them now.
        if (!FD_ISSET(socket, &read_fds)) {
            report(TcpRecvStatus::Interrupted);
            return {};
        }
    }

    std::vector<uint8_t> buffer(buffer_size);

    const auto bytes_received =
        recv(socket, reinterpret_cast<char*>(buffer.data()), socket_io_length(buffer_size), 0);
    if (bytes_received == RATS_SOCKET_ERROR) {
        int error = get_last_socket_error();
#ifdef _WIN32
        if (error == WSAEWOULDBLOCK) { report(TcpRecvStatus::Timeout); return {}; }
#else
        if (error == EAGAIN || error == EWOULDBLOCK) { report(TcpRecvStatus::Timeout); return {}; }
        if (error == EINTR) { report(TcpRecvStatus::Timeout); return {}; }
#endif
        DEGITX_LOG_ERROR(kLogSocket, "Failed to receive TCP data from socket {} (error: {})",
                         socket, socket_error_string(error));
        report(TcpRecvStatus::Error);
        return {};
    }

    if (bytes_received == 0) {
        DEGITX_LOG_DEBUG(kLogSocket, "Connection closed by peer on socket {}", socket);
        report(TcpRecvStatus::Closed);
        return {};
    }

    DEGITX_LOG_DEBUG(kLogSocket, "Received {} bytes from TCP socket {}", bytes_received, socket);
    buffer.resize(static_cast<size_t>(bytes_received));
    return buffer;
}

// ── Framed message protocol ────────────────────────────────────────────────

int send_tcp_message(socket_t socket, const std::vector<uint8_t>& message) {
    // Create length prefix (4 bytes, network byte order)
    uint32_t message_length = static_cast<uint32_t>(message.size());
    uint32_t length_prefix = htonl(message_length);

    std::vector<uint8_t> prefix_data(reinterpret_cast<const uint8_t*>(&length_prefix),
                                     reinterpret_cast<const uint8_t*>(&length_prefix) + 4);
    int prefix_sent = send_tcp_data(socket, prefix_data);
    if (prefix_sent != 4) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to send message length prefix to socket {}", socket);
        return -1;
    }

    int message_sent = send_tcp_data(socket, message);
    if (message_sent != static_cast<int>(message.size())) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to send complete message to socket {}", socket);
        return -1;
    }

    DEGITX_LOG_DEBUG(kLogSocket, "Successfully sent framed message ({} bytes) to socket {}",
                     message.size(), socket);
    return prefix_sent + message_sent;
}

static std::vector<uint8_t> receive_exact_bytes(socket_t socket, size_t num_bytes) {
    std::vector<uint8_t> result;
    result.reserve(num_bytes);

    size_t total_received = 0;
    while (total_received < num_bytes) {
        std::vector<uint8_t> buffer(num_bytes - total_received);
        const auto bytes_received =
            recv(socket, reinterpret_cast<char*>(buffer.data()), socket_io_length(buffer.size()), 0);

        if (bytes_received == RATS_SOCKET_ERROR) {
            int error = get_last_socket_error();
#ifdef _WIN32
            if (error == WSAEWOULDBLOCK) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
#else
            if (error == EAGAIN || error == EWOULDBLOCK) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
#endif
            DEGITX_LOG_ERROR(kLogSocket, "Failed to receive exact bytes from socket {} (error: {})",
                             socket, socket_error_string(error));
            return {};
        }

        if (bytes_received == 0) {
            DEGITX_LOG_DEBUG(kLogSocket, "Connection closed by peer while receiving exact bytes "
                             "on socket {}", socket);
            return {};
        }

        result.insert(result.end(), buffer.begin(), buffer.begin() + bytes_received);
        total_received += static_cast<size_t>(bytes_received);
    }

    DEGITX_LOG_DEBUG(kLogSocket, "Successfully received {} exact bytes from socket {}",
                     total_received, socket);
    return result;
}

std::vector<uint8_t> receive_tcp_message(socket_t socket) {
    // Receive the 4-byte length prefix
    std::vector<uint8_t> length_data = receive_exact_bytes(socket, 4);
    if (length_data.size() != 4) {
        if (!length_data.empty()) {
            DEGITX_LOG_ERROR(kLogSocket, "Failed to receive complete length prefix from socket {} "
                             "(got {} bytes)", socket, length_data.size());
        }
        return {};
    }

    uint32_t length_prefix;
    memcpy(&length_prefix, length_data.data(), 4);
    uint32_t message_length = ntohl(length_prefix);

    if (message_length == 0) {
        DEGITX_LOG_DEBUG(kLogSocket, "Received keep-alive message (length 0) from socket {}",
                         socket);
        return {};
    }

    if (message_length > 100 * 1024 * 1024) { // 100MB limit
        DEGITX_LOG_ERROR(kLogSocket, "Message length too large: {} bytes from socket {}",
                         message_length, socket);
        return {};
    }

    std::vector<uint8_t> message = receive_exact_bytes(socket, message_length);
    if (message.size() != message_length) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to receive complete message from socket {} (expected "
                         "{} bytes, got {})", socket, message_length, message.size());
        return {};
    }

    DEGITX_LOG_DEBUG(kLogSocket, "Successfully received framed message ({} bytes) from socket {}",
                     message_length, socket);
    return message;
}

// ── String convenience ──────────────────────────────────────────────────────

int send_tcp_string(socket_t socket, const std::string& data) {
    std::vector<uint8_t> binary_data(data.begin(), data.end());
    return send_tcp_data(socket, binary_data);
}

// ── UDP Socket Functions ────────────────────────────────────────────────────

socket_t create_udp_socket(int port, const std::string& bind_address, AddressFamily af,
                           UdpPortMode mode) {
    if (!validate_port(port)) return RATS_INVALID_SOCKET;

    const char* af_label = (af == AddressFamily::IPv4) ? "IPv4" :
                           (af == AddressFamily::IPv6) ? "IPv6" : "dual stack";
    DEGITX_LOG_DEBUG(kLogSocket, "Creating {} UDP socket on port {}{}", af_label, port,
                     (bind_address.empty() ? "" : " bound to " + bind_address));

    int family = (af == AddressFamily::IPv4) ? AF_INET : AF_INET6;

    socket_t udp_socket = socket(family, SOCK_DGRAM, 0);
    if (udp_socket == RATS_INVALID_SOCKET) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to create {} UDP socket (error: {})", af_label,
                         socket_error_string(get_last_socket_error()));
        return RATS_INVALID_SOCKET;
    }

#ifdef _WIN32
    // Disable the Windows-only "UDP connection reset" behaviour. By default, when a
    // datagram we sent provokes an ICMP "port unreachable", Windows fails the *next*
    // recvfrom() on this socket with WSAECONNRESET — nonsensical for a connectionless
    // protocol. A DHT constantly sends to dead/unreachable nodes, so without this every
    // such ICMP would cost us a receive cycle. FALSE turns it off.
    {
        BOOL connreset = FALSE;
        DWORD bytes_returned = 0;
        WSAIoctl(udp_socket, SIO_UDP_CONNRESET, &connreset, sizeof(connreset),
                 nullptr, 0, &bytes_returned, nullptr, nullptr);
    }
#endif

    // Reuse the address — but only for a port we asked for by number, and only when
    // the caller has not said the port must be its own.
    //
    // Never when the kernel is choosing the port. On a datagram socket the option
    // does not merely relax rebinding, it takes the port out of the set an auto-bind
    // must avoid: asked for port 0, the kernel may return a port another socket
    // already holds, provided that one set the option too — and every UDP socket
    // here did. The two then share the port and the kernel picks one of them per
    // datagram, so a dial-only socket can land on the port a listener beside it is
    // serving and start eating its traffic. Rare, and invisible from either end.
    //
    // Exclusive asks for the same guarantee on a port given by number, where the
    // clash is not rare at all: two subsystems can want one number by protocol. Not
    // setting the option is what makes *our* bind fail over somebody else's socket;
    // SO_EXCLUSIVEADDRUSE closes the other direction on Windows, where a later bind
    // that does set SO_REUSEADDR would otherwise take the port out from under us.
    if (port != 0 && mode == UdpPortMode::Shared) {
        int opt = 1;
        if (setsockopt(udp_socket, SOL_SOCKET, SO_REUSEADDR,
                       reinterpret_cast<char*>(&opt), sizeof(opt)) == RATS_SOCKET_ERROR) {
            DEGITX_LOG_ERROR(kLogSocket, "Failed to set {} UDP socket options (error: {})",
                             af_label, socket_error_string(get_last_socket_error()));
            close_socket(udp_socket);
            return RATS_INVALID_SOCKET;
        }
    }
#ifdef _WIN32
    if (port != 0 && mode == UdpPortMode::Exclusive) {
        // Best-effort: not having it still leaves the bind itself exclusive, which
        // is the half that matters for a socket opened after the one it clashes with.
        int opt = 1;
        if (setsockopt(udp_socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                       reinterpret_cast<char*>(&opt), sizeof(opt)) == RATS_SOCKET_ERROR) {
            DEGITX_LOG_DEBUG(kLogSocket, "SO_EXCLUSIVEADDRUSE unavailable on {} UDP socket "
                             "(error: {})", af_label,
                             socket_error_string(get_last_socket_error()));
        }
    }
#endif

    // For IPv6/DualStack sockets, configure IPV6_V6ONLY
    if (family == AF_INET6) {
        int ipv6_only = (af == AddressFamily::IPv6) ? 1 : 0;
        if (setsockopt(udp_socket, IPPROTO_IPV6, IPV6_V6ONLY,
                       reinterpret_cast<char*>(&ipv6_only), sizeof(ipv6_only)) == RATS_SOCKET_ERROR) {
            if (af == AddressFamily::DualStack) {
                DEGITX_LOG_WARN(kLogSocket, "Failed to disable IPv6-only mode, will be IPv6 only "
                                "(error: {})",
                                socket_error_string(get_last_socket_error()));
            }
        }
    }

    // Bind
    if (family == AF_INET) {
        sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<uint16_t>(port));

        if (bind_address.empty()) {
            addr.sin_addr.s_addr = INADDR_ANY;
        } else {
            if (inet_pton(AF_INET, bind_address.c_str(), &addr.sin_addr) != 1) {
                DEGITX_LOG_ERROR(kLogSocket, "Invalid IPv4 bind address: {}", bind_address);
                close_socket(udp_socket);
                return RATS_INVALID_SOCKET;
            }
        }

        if (bind(udp_socket, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == RATS_SOCKET_ERROR) {
            const int error = get_last_socket_error();
            // An Exclusive bind losing a contested port is the question being
            // answered, not a fault: the caller asked precisely so it could move.
            if (mode == UdpPortMode::Exclusive) {
                DEGITX_LOG_DEBUG(kLogSocket, "Port {} already held, {} UDP bind declined (error: "
                                 "{})", port, af_label, socket_error_string(error));
            } else {
                DEGITX_LOG_ERROR(kLogSocket, "Failed to bind {} UDP socket to port {} (error: {})",
                                 af_label, port, socket_error_string(error));
            }
            return fail_socket(udp_socket, error);
        }
    } else {
        sockaddr_in6 addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(static_cast<uint16_t>(port));

        if (bind_address.empty()) {
            addr.sin6_addr = in6addr_any;
        } else {
            if (inet_pton(AF_INET6, bind_address.c_str(), &addr.sin6_addr) != 1) {
                DEGITX_LOG_ERROR(kLogSocket, "Invalid IPv6 bind address: {}", bind_address);
                close_socket(udp_socket);
                return RATS_INVALID_SOCKET;
            }
        }

        if (bind(udp_socket, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == RATS_SOCKET_ERROR) {
            const int error = get_last_socket_error();
            // An Exclusive bind losing a contested port is the question being
            // answered, not a fault: the caller asked precisely so it could move.
            if (mode == UdpPortMode::Exclusive) {
                DEGITX_LOG_DEBUG(kLogSocket, "Port {} already held, {} UDP bind declined (error: "
                                 "{})", port, af_label, socket_error_string(error));
            } else {
                DEGITX_LOG_ERROR(kLogSocket, "Failed to bind {} UDP socket to port {} (error: {})",
                                 af_label, port, socket_error_string(error));
            }
            return fail_socket(udp_socket, error);
        }
    }

    // Log the actual bound port
    if (port == 0) {
        int actual_port = get_bound_port(udp_socket);
        if (actual_port > 0) {
            DEGITX_LOG_DEBUG(kLogSocket, "{} UDP socket bound to ephemeral port {}", af_label,
                             actual_port);
        } else {
            DEGITX_LOG_DEBUG(kLogSocket, "{} UDP socket bound to ephemeral port (unknown)",
                             af_label);
        }
    } else {
        DEGITX_LOG_DEBUG(kLogSocket, "{} UDP socket bound to port {}", af_label, port);
    }

    return udp_socket;
}

// Build a sockaddr for sending UDP data to the given host:port.
// For DualStack/IPv6 sockets, IPv4 addresses are mapped to ::ffff:x.x.x.x
static bool build_udp_dest_addr(const std::string& host, int port, AddressFamily af,
                                sockaddr_storage& addr, socklen_t& addr_len) {
    memset(&addr, 0, sizeof(addr));

    // Native IPv6 address, or hostname that must resolve to IPv6 (pure IPv6 socket).
    // A pure IPv6 socket (V6ONLY) cannot send to IPv4-mapped addresses, so hostnames
    // are resolved via AAAA records here.
    std::string ipv6_host;
    if (network_utils::is_valid_ipv6(host)) {
        ipv6_host = host;
    } else if (af == AddressFamily::IPv6) {
        ipv6_host = network_utils::resolve_hostname_v6(host);
        if (ipv6_host.empty()) {
            DEGITX_LOG_DEBUG(kLogSocket, "Failed to resolve hostname to IPv6: {}", host);
            return false;
        }
    }
    if (!ipv6_host.empty()) {
        auto* a6 = reinterpret_cast<sockaddr_in6*>(&addr);
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET6, ipv6_host.c_str(), &a6->sin6_addr) <= 0) {
            DEGITX_LOG_ERROR(kLogSocket, "Invalid IPv6 address: {}", ipv6_host);
            return false;
        }
        addr_len = sizeof(sockaddr_in6);
        return true;
    }

    // Resolve IPv4 / hostname
    std::string resolved_ip = network_utils::resolve_hostname(host);
    if (resolved_ip.empty()) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to resolve hostname: {}", host);
        return false;
    }

    if (af == AddressFamily::IPv4) {
        // Pure IPv4 socket
        auto* a4 = reinterpret_cast<sockaddr_in*>(&addr);
        a4->sin_family = AF_INET;
        a4->sin_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET, resolved_ip.c_str(), &a4->sin_addr) <= 0) {
            DEGITX_LOG_ERROR(kLogSocket, "Invalid IPv4 address: {}", resolved_ip);
            return false;
        }
        addr_len = sizeof(sockaddr_in);
    } else {
        // DualStack / IPv6 → IPv4-mapped IPv6 address (::ffff:x.x.x.x)
        auto* a6 = reinterpret_cast<sockaddr_in6*>(&addr);
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons(static_cast<uint16_t>(port));

        struct in_addr ipv4_addr;
        if (inet_pton(AF_INET, resolved_ip.c_str(), &ipv4_addr) <= 0) {
            DEGITX_LOG_ERROR(kLogSocket, "Invalid IPv4 address: {}", resolved_ip);
            return false;
        }
        a6->sin6_addr.s6_addr[10] = 0xff;
        a6->sin6_addr.s6_addr[11] = 0xff;
        memcpy(&a6->sin6_addr.s6_addr[12], &ipv4_addr.s_addr, 4);
        addr_len = sizeof(sockaddr_in6);
    }
    return true;
}

int send_udp_data(socket_t socket, const std::vector<uint8_t>& data,
                  const std::string& host, int port, AddressFamily af) {
    DEGITX_LOG_DEBUG(kLogSocket, "Sending {} bytes to {}:{}", data.size(), host, port);

    sockaddr_storage dest_addr;
    socklen_t addr_len;
    if (!build_udp_dest_addr(host, port, af, dest_addr, addr_len)) {
        return -1;
    }

    const auto bytes_sent =
        sendto(socket, reinterpret_cast<const char*>(data.data()), socket_io_length(data.size()), 0,
               reinterpret_cast<sockaddr*>(&dest_addr), addr_len);
    if (bytes_sent == RATS_SOCKET_ERROR) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to send UDP data to {}:{} (error: {})", host, port,
                         socket_error_string(get_last_socket_error()));
        return -1;
    }

    DEGITX_LOG_DEBUG(kLogSocket, "Successfully sent {} bytes to {}:{}", bytes_sent, host, port);
    return static_cast<int>(bytes_sent);  // one datagram: at most 64 KiB
}

// Build a UDP destination sockaddr straight from a numeric Address — no hostname
// resolution and no inet_pton, just a memcpy of the raw address bytes. On a
// DualStack/IPv6 socket an IPv4 address is written as an IPv4-mapped IPv6 address.
static bool build_udp_dest_addr(const IpAddress& ip, int port, AddressFamily af,
                                sockaddr_storage& addr, socklen_t& addr_len) {
    memset(&addr, 0, sizeof(addr));
    if (ip.is_v6()) {
        auto* a6 = reinterpret_cast<sockaddr_in6*>(&addr);
        a6->sin6_family = AF_INET6;
        a6->sin6_port   = htons(static_cast<uint16_t>(port));
        memcpy(&a6->sin6_addr, ip.bytes().data(), 16);
        addr_len = sizeof(sockaddr_in6);
        return true;
    }
    if (ip.is_v4()) {
        if (af == AddressFamily::IPv4) {
            auto* a4 = reinterpret_cast<sockaddr_in*>(&addr);
            a4->sin_family = AF_INET;
            a4->sin_port   = htons(static_cast<uint16_t>(port));
            memcpy(&a4->sin_addr, ip.bytes().data(), 4);
            addr_len = sizeof(sockaddr_in);
        } else {
            auto* a6 = reinterpret_cast<sockaddr_in6*>(&addr);
            a6->sin6_family = AF_INET6;
            a6->sin6_port   = htons(static_cast<uint16_t>(port));
            a6->sin6_addr.s6_addr[10] = 0xff;
            a6->sin6_addr.s6_addr[11] = 0xff;
            memcpy(&a6->sin6_addr.s6_addr[12], ip.bytes().data(), 4);
            addr_len = sizeof(sockaddr_in6);
        }
        return true;
    }
    return false;  // unspecified — nothing to send to
}

int send_udp_data(socket_t socket, const std::vector<uint8_t>& data,
                  const Address& dest, AddressFamily af) {
    sockaddr_storage dest_addr;
    socklen_t addr_len;
    if (!build_udp_dest_addr(dest.ip, dest.port, af, dest_addr, addr_len)) return -1;

    const auto bytes_sent =
        sendto(socket, reinterpret_cast<const char*>(data.data()), socket_io_length(data.size()), 0,
               reinterpret_cast<sockaddr*>(&dest_addr), addr_len);
    if (bytes_sent == RATS_SOCKET_ERROR) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to send UDP data to {} (error: {})", dest.to_string(),
                         socket_error_string(get_last_socket_error()));
        return -1;
    }
    return static_cast<int>(bytes_sent);  // one datagram: at most 64 KiB
}

bool set_socket_buffer_sizes(socket_t socket, int recv_bytes, int send_bytes) {
    bool ok = true;
    if (recv_bytes > 0 &&
        setsockopt(socket, SOL_SOCKET, SO_RCVBUF,
                   reinterpret_cast<const char*>(&recv_bytes), sizeof(recv_bytes)) != 0) {
        DEGITX_LOG_DEBUG(kLogSocket, "Could not set SO_RCVBUF to {}", recv_bytes);
        ok = false;
    }
    if (send_bytes > 0 &&
        setsockopt(socket, SOL_SOCKET, SO_SNDBUF,
                   reinterpret_cast<const char*>(&send_bytes), sizeof(send_bytes)) != 0) {
        DEGITX_LOG_DEBUG(kLogSocket, "Could not set SO_SNDBUF to {}", send_bytes);
        ok = false;
    }
    return ok;
}

bool set_tcp_nodelay(socket_t socket) {
    const int on = 1;
    if (setsockopt(socket, IPPROTO_TCP, TCP_NODELAY,
                   reinterpret_cast<const char*>(&on), sizeof(on)) != 0) {
        DEGITX_LOG_DEBUG(kLogSocket, "Could not disable Nagle on socket {}", socket);
        return false;
    }
    return true;
}

bool set_tcp_notsent_lowat(socket_t socket, int bytes) {
#ifdef TCP_NOTSENT_LOWAT
    if (setsockopt(socket, IPPROTO_TCP, TCP_NOTSENT_LOWAT,
                   reinterpret_cast<const char*>(&bytes), sizeof(bytes)) != 0) {
        DEGITX_LOG_DEBUG(kLogSocket, "Could not set TCP_NOTSENT_LOWAT on socket {}", socket);
        return false;
    }
    return true;
#else
    (void)socket;
    (void)bytes;
    return false;
#endif
}

std::ptrdiff_t send_udp_to(socket_t socket, const void* data, size_t len,
                           const Address& dest, AddressFamily af) {
    sockaddr_storage dest_addr;
    socklen_t addr_len;
    if (!build_udp_dest_addr(dest.ip, dest.port, af, dest_addr, addr_len)) return -1;

    const auto sent = sendto(socket, static_cast<const char*>(data), socket_io_length(len), 0,
                             reinterpret_cast<sockaddr*>(&dest_addr), addr_len);
    if (sent != RATS_SOCKET_ERROR) return sent;

    const int error = get_last_socket_error();
#ifdef _WIN32
    if (error == WSAEWOULDBLOCK) return 0;
#else
    if (error == EAGAIN || error == EWOULDBLOCK || error == ENOBUFS) return 0;
#endif
    // A datagram socket reports per-destination problems (ICMP unreachable on a
    // connected socket, a route that just went away) asynchronously on a later call.
    // They say nothing about the socket itself, so they are the caller's business,
    // not a fatal condition — hence a debug log rather than an error.
    DEGITX_LOG_DEBUG(kLogSocket, "Failed to send datagram to {} (error: {})", dest.to_string(),
                     socket_error_string(error));
    return -1;
}

std::ptrdiff_t recv_udp_from(socket_t socket, void* buffer, size_t len, Address& from) {
    sockaddr_storage sender_addr;
    socklen_t sender_addr_len = sizeof(sender_addr);

    const auto received = recvfrom(socket, static_cast<char*>(buffer), socket_io_length(len), 0,
                                   reinterpret_cast<sockaddr*>(&sender_addr), &sender_addr_len);
    if (received != RATS_SOCKET_ERROR) {
        extract_sender_peer(sender_addr, from);
        return received;
    }

    const int error = get_last_socket_error();
#ifdef _WIN32
    if (error == WSAEWOULDBLOCK) return kUdpRecvWouldBlock;
    // Windows reports an ICMP port-unreachable for a *previous* datagram as an error
    // on the next recvfrom(). It concerns one destination, not the socket, so keep
    // draining rather than treating the whole mux as broken.
    if (error == WSAECONNRESET || error == WSAENETRESET) return kUdpRecvError;
#else
    if (error == EAGAIN || error == EWOULDBLOCK) return kUdpRecvWouldBlock;
    if (error == EINTR || error == ECONNREFUSED) return kUdpRecvError;
#endif
    DEGITX_LOG_DEBUG(kLogSocket, "Failed to receive datagram: {}", socket_error_string(error));
    return kUdpRecvError;
}

bool to_sockaddr(const Address& to, AddressFamily af, sockaddr_storage& addr, socklen_t& len) {
    return build_udp_dest_addr(to.ip, to.port, af, addr, len);
}

Address address_from_sockaddr(const sockaddr_storage& addr) {
    Address peer;
    extract_sender_peer(addr, peer);
    return peer;
}

std::vector<uint8_t> receive_udp_data(socket_t socket, size_t buffer_size, Address& sender_peer,
                                      int timeout_ms, socket_t interrupt_fd, bool* error_out) {
    if (error_out) *error_out = false;

    // Handle timeout (and optional interrupt socket) using select. When no interrupt
    // fd is supplied this path is identical to the plain timeout behavior.
    const bool have_interrupt = is_valid_socket(interrupt_fd);
    if (timeout_ms >= 0 || have_interrupt) {
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(socket, &read_fds);
        socket_t maxfd = socket;
        if (have_interrupt) {
            FD_SET(interrupt_fd, &read_fds);
            if (interrupt_fd > maxfd) maxfd = interrupt_fd;
        }

        struct timeval timeout;
        struct timeval* ptimeout = nullptr; // timeout_ms < 0 => block until readable
        if (timeout_ms >= 0) {
            timeout.tv_sec = timeout_ms / 1000;
            timeout.tv_usec = (timeout_ms % 1000) * 1000;
            ptimeout = &timeout;
        }

        int result = select(static_cast<int>(maxfd) + 1, &read_fds, nullptr, nullptr, ptimeout);
        if (result == 0) {
            // Timeout with no data — normal control flow for a polling/idle loop, so it's
            // deliberately not logged (it would spam every idle cycle, e.g. the DHT runner).
            return {};
        } else if (result < 0) {
            const int error = get_last_socket_error();
#ifndef _WIN32
            // A signal cut the wait short — nothing is wrong with the socket. select()
            // is never restarted by SA_RESTART, so a host process with a periodic timer
            // signal (a sampling profiler, say) can hit this on every poll; reporting it
            // as an error would let a caller that counts consecutive failures give up on
            // a perfectly healthy socket. Report "no data" and let it poll again.
            if (error == EINTR) { return {}; }
#endif
            DEGITX_LOG_ERROR(kLogSocket, "Select error while waiting for UDP data: {}",
                             socket_error_string(error));
            if (error_out) *error_out = true;
            return {};
        }
        // Prefer real data: if a datagram arrived alongside a wakeup, read it now rather
        // than deferring it a loop iteration. The wakeup byte stays buffered and is drained
        // by the caller right after, so no wakeup is lost by checking data first.
        if (!FD_ISSET(socket, &read_fds)) {
            // No data — must have been the interrupt socket (e.g. stop/posted work).
            // Report no data so the caller can re-check its stop flag / run posted tasks.
            return {};
        }
    }

    std::vector<uint8_t> buffer(buffer_size);
    sockaddr_storage sender_addr;
    socklen_t sender_addr_len = sizeof(sender_addr);

    const auto bytes_received =
        recvfrom(socket, reinterpret_cast<char*>(buffer.data()), socket_io_length(buffer_size), 0,
                 reinterpret_cast<sockaddr*>(&sender_addr), &sender_addr_len);

    if (bytes_received == RATS_SOCKET_ERROR) {
        int error = get_last_socket_error();
#ifdef _WIN32
        if (error == WSAEWOULDBLOCK) { return {}; }
        // Windows reports an ICMP port-unreachable for a *previous* datagram as an error
        // on the next recvfrom(). It concerns one destination, not the socket, so it is
        // not a reason to declare the receive path broken. Same classification as
        // recv_udp_from().
        if (error == WSAECONNRESET || error == WSAENETRESET) {
            DEGITX_LOG_DEBUG(kLogSocket, "Transient UDP receive error: {}",
                             socket_error_string(error));
            return {};
        }
#else
        if (error == EAGAIN || error == EWOULDBLOCK) { return {}; }
        // EINTR is a signal, ECONNREFUSED an asynchronous ICMP unreachable for one
        // destination — neither says anything about the socket itself. Same
        // classification as recv_udp_from().
        if (error == EINTR || error == ECONNREFUSED) {
            DEGITX_LOG_DEBUG(kLogSocket, "Transient UDP receive error: {}",
                             socket_error_string(error));
            return {};
        }
#endif
        DEGITX_LOG_DEBUG(kLogSocket, "Failed to receive UDP data: {}", socket_error_string(error));
        if (error_out) *error_out = true;
        return {};
    }

    if (bytes_received == 0) {
        DEGITX_LOG_DEBUG(kLogSocket, "Received empty UDP packet");
        return {};
    }

    extract_sender_peer(sender_addr, sender_peer);

    DEGITX_LOG_DEBUG(kLogSocket, "Received {} bytes from {}", bytes_received,
                     sender_peer.to_string());

    buffer.resize(static_cast<size_t>(bytes_received));
    return buffer;
}

// ── Common Socket Functions ─────────────────────────────────────────────────

void close_socket(socket_t socket, bool force) {
    if (is_valid_socket(socket)) {
        DEGITX_LOG_DEBUG(kLogSocket, "Closing socket {}", socket);

        if (force) {
            struct linger lin;
            lin.l_onoff = 1;
            lin.l_linger = 0;
            setsockopt(socket, SOL_SOCKET, SO_LINGER,
                       reinterpret_cast<const char*>(&lin), sizeof(lin));

            DEGITX_LOG_DEBUG(kLogSocket, "Performing shutdown for TCP socket {}", socket);
#ifdef _WIN32
            shutdown(socket, SD_BOTH);
#else
            shutdown(socket, SHUT_RDWR);
#endif
        }

#ifdef _WIN32
        ::closesocket(socket);
#else
        ::close(socket);
#endif
    }
}

bool is_valid_socket(socket_t socket) {
    return socket != RATS_INVALID_SOCKET;
}

bool set_socket_nonblocking(socket_t socket) {
#ifdef _WIN32
    unsigned long mode = 1;
    if (ioctlsocket(socket, static_cast<long>(FIONBIO), &mode) != 0) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to set socket to non-blocking mode (error: {})",
                         socket_error_string(get_last_socket_error()));
        return false;
    }
#else
    int flags = fcntl(socket, F_GETFL, 0);
    if (flags == -1) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to get socket flags (error: {})",
                         socket_error_string(get_last_socket_error()));
        return false;
    }

    if (fcntl(socket, F_SETFL, flags | O_NONBLOCK) == -1) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to set socket to non-blocking mode (error: {})",
                         socket_error_string(get_last_socket_error()));
        return false;
    }
#endif

    DEGITX_LOG_DEBUG(kLogSocket, "Socket set to non-blocking mode");
    return true;
}

bool set_socket_blocking(socket_t socket) {
#ifdef _WIN32
    unsigned long mode = 0;
    if (ioctlsocket(socket, static_cast<long>(FIONBIO), &mode) != 0) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to set socket to blocking mode (error: {})",
                         socket_error_string(get_last_socket_error()));
        return false;
    }
#else
    int flags = fcntl(socket, F_GETFL, 0);
    if (flags == -1) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to get socket flags (error: {})",
                         socket_error_string(get_last_socket_error()));
        return false;
    }

    if (fcntl(socket, F_SETFL, flags & ~O_NONBLOCK) == -1) {
        DEGITX_LOG_ERROR(kLogSocket, "Failed to set socket to blocking mode (error: {})",
                         socket_error_string(get_last_socket_error()));
        return false;
    }
#endif

    DEGITX_LOG_DEBUG(kLogSocket, "Socket set to blocking mode");
    return true;
}

int get_bound_port(socket_t socket) {
    sockaddr_storage bound_addr;
    socklen_t addr_len = sizeof(bound_addr);
    if (getsockname(socket, reinterpret_cast<sockaddr*>(&bound_addr), &addr_len) != 0) {
        return 0;
    }

    if (bound_addr.ss_family == AF_INET) {
        return ntohs(reinterpret_cast<sockaddr_in*>(&bound_addr)->sin_port);
    } else if (bound_addr.ss_family == AF_INET6) {
        return ntohs(reinterpret_cast<sockaddr_in6*>(&bound_addr)->sin6_port);
    }

    return 0;
}

} // namespace librats
