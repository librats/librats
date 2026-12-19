#pragma once

#include "librats/core/address.h"
#include "librats/core/bytes.h"
#include "librats/core/result.h"

#include <degitx/net/io.hpp>

#include <span>
#include <string>
#include <functional>
#include <optional>
#include <vector>
#include <algorithm>
#include <climits>
#include <cstddef>
#include <cstdint>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #ifdef _MSC_VER
        #pragma comment(lib, "ws2_32.lib")
    #endif
#else
    #include <sys/socket.h>
    #include <arpa/inet.h>
    #include <netinet/in.h>
    #include <unistd.h>
#endif

namespace librats {

/*
 * socket_t and the sentinel values live in the namespace, and the macros carry
 * the RATS_ prefix, because this header is installed: a bare `socket_t` typedef
 * or a bare `closesocket` macro at global scope collides with any other library
 * that installs the same portability shim (and a function-like macro named
 * `closesocket` would silently rewrite the consumer's own calls). Use
 * close_socket() below rather than reintroducing that macro.
 */
#ifdef _WIN32
    typedef SOCKET socket_t;
    #define RATS_INVALID_SOCKET INVALID_SOCKET
    #define RATS_SOCKET_ERROR SOCKET_ERROR
#else
    typedef int socket_t;
    #define RATS_INVALID_SOCKET -1
    #define RATS_SOCKET_ERROR -1
#endif


/**
 * Whether a UDP bind is allowed to land on a port another socket already holds.
 *
 * On a datagram socket SO_REUSEADDR does not mean what it means for TCP. There is
 * no TIME_WAIT to wait out, so what the option actually buys is the right to bind
 * a port somebody else is already serving — and then the kernel hands each arriving
 * datagram to one of the two, by a rule neither of them can see. Both sockets read
 * a fraction of a stream neither of them is meant to share, and nothing reports an
 * error at any point.
 *
 * `Shared` is the historical default and is right for a port only one subsystem
 * ever wants. `Exclusive` is for a port that is *also* plausibly somebody else's —
 * the BitTorrent uTP mux, which by protocol wants the same number the DHT is
 * already serving. There the bind must fail loudly so the caller can move.
 */
enum class UdpPortMode {
    Shared,     ///< May bind over an existing holder (SO_REUSEADDR).
    Exclusive   ///< Bind fails if the port is taken, and refuses later sharers.
};

// Socket Library Initialization
/**
 * Initialize the socket library
 * @return true if successful, false otherwise
 */
bool init_socket_library();

/**
 * Cleanup the socket library
 */
void cleanup_socket_library();

// TCP Socket Functions
/**
 * Create a TCP client socket and connect to a server using dual stack (IPv6 with IPv4 fallback)
 * @param host The hostname or IP address to connect to
 * @param port The port number to connect to
 * @param timeout_ms Connection timeout in milliseconds (0 for blocking)
 * @return Socket handle, or RATS_INVALID_SOCKET on error
 */
socket_t create_tcp_client(const std::string& host, int port, int timeout_ms = 0);

/**
 * Begin a non-blocking TCP connect (for use with an event loop).
 *
 * Creates a non-blocking socket and initiates connect() without waiting. The
 * returned socket's connection is typically still in progress: register it for
 * writable, and once it signals writable call tcp_connect_result() to learn the
 * outcome. Prefers IPv6, falls back to IPv4 at resolution time.
 *
 * @param host The hostname or IP address to connect to
 * @param port The port number to connect to
 * @return A non-blocking socket with a connect in progress (or completed), or
 *         RATS_INVALID_SOCKET if the socket could not be created/resolved.
 */
socket_t tcp_connect_start(const std::string& host, int port);

/**
 * Report the result of a non-blocking connect once the socket is writable.
 * @param socket The socket previously returned by tcp_connect_start()
 * @return 0 if the connection succeeded, otherwise the socket error code.
 */
int tcp_connect_result(socket_t socket);

/**
 * Create a TCP server socket and bind to a port
 * @param port The port number to bind to
 * @param backlog The maximum number of pending connections
 * @param bind_address The interface IP address to bind to (empty for all interfaces)
 * @param af Address family (DualStack by default)
 * @return Socket handle, or RATS_INVALID_SOCKET on error
 */
socket_t create_tcp_server(int port, int backlog = 5, const std::string& bind_address = "",
                           AddressFamily af = AddressFamily::DualStack);

/**
 * Accept a client connection on a server socket
 * @param server_socket The server socket handle
 * @return Client socket handle, or RATS_INVALID_SOCKET on error
 */
socket_t accept_client(socket_t server_socket);

/**
 * Keep a peer that hung up from killing the process with SIGPIPE.
 *
 * Writing to a socket whose peer has closed raises SIGPIPE, whose default
 * disposition terminates the process. Linux suppresses it per-send with
 * MSG_NOSIGNAL; macOS/BSD have no such flag and suppress it per-socket instead, so
 * every TCP socket we may send on has to carry SO_NOSIGPIPE. Windows has no SIGPIPE
 * at all, and there this is a no-op.
 *
 * The socket helpers here (create_tcp_client / tcp_connect_start / accept_client)
 * already do this. Call it yourself only when you take a socket straight from
 * ::accept() — the option is *not* inherited from the listening socket.
 */
void suppress_sigpipe(socket_t socket);

/**
 * Who a connected socket is connected to. nullopt on error. Note the port is the
 * peer's ephemeral SOURCE port, not its listen port.
 */
std::optional<Address> get_peer_address(socket_t socket);

/**
 * Send data through a TCP socket
 * @param socket The socket handle
 * @param data The binary data to send
 * @return Number of bytes sent, or -1 on error
 */
int send_tcp_data(socket_t socket, const std::vector<uint8_t>& data);

/// Most slices send_vectored() will pass to the kernel in one call. Callers size
/// their slice arrays with this; anything beyond it simply goes out next round.
///
/// Sized so the syscall runs out of *bytes* before it runs out of slices. A queued
/// message costs two slices (its length prefix + its body), so 64 slices would cap a
/// single send at 32 messages — with small frames that is ~45 KiB, well under what a
/// socket will take, and a backlog would need more syscalls than a plain contiguous
/// buffer. 256 slices (4 KiB on the stack) keeps the kernel, not this
/// array, the limiting factor. send_vectored() additionally clamps to IOV_MAX.
constexpr size_t kMaxSendSlices = 256;

/**
 * Scatter/gather send: hand several non-contiguous slices to the kernel in a
 * single syscall (sendmsg on POSIX, WSASend on Windows). A backlog of framed
 * messages then costs one syscall instead of one per message — the reason
 * degitx::net::SendBuffer::gather() exists.
 *
 * Non-blocking sockets may accept only part of the data, exactly as send() does.
 *
 * @param socket The socket handle
 * @param slices Contiguous runs to send, in order (slices beyond kMaxSendSlices
 *               are ignored — the caller sends them on the next round)
 * @return Bytes accepted (possibly a partial write), or -1 on error, in which case
 *         errno / WSAGetLastError() holds the reason (EWOULDBLOCK when the socket's
 *         send buffer is full).
 */
std::ptrdiff_t send_vectored(socket_t socket, std::span<const degitx::net::ConstBuffer> slices);

/**
 * Why an empty receive_tcp_data() result came back.
 *
 * An empty vector alone cannot be acted on: "nothing arrived yet", "the peer hung
 * up" and "this socket is dead" call for opposite reactions (wait again / stop
 * reading / give up), and a reader with a deadline must be able to tell them
 * apart. Mirrors the error_out flag of receive_udp_data().
 */
enum class TcpRecvStatus {
    Data,        ///< Bytes were received (the only status with a non-empty result).
    Timeout,     ///< The wait expired with nothing readable. Retry if the budget allows.
    Interrupted, ///< interrupt_fd became readable — the caller wants out (shutdown).
    Closed,      ///< The peer closed the connection: an orderly EOF, not an error.
    Error,       ///< The socket failed; it will never deliver again.
};

/**
 * Receive data from a TCP socket, optionally bounded by a deadline.
 *
 * With the default timeout_ms == -1 and no interrupt socket this blocks until the
 * socket is readable, exactly as a bare recv() does. Any caller talking to a host
 * it does not control MUST pass a timeout: a peer that answers and then simply
 * holds the connection open (an HTTP/1.1 keep-alive server, say) never produces
 * the EOF a "read until empty" loop waits for, and the thread parks forever.
 *
 * @param socket The socket handle
 * @param buffer_size Maximum number of bytes to receive
 * @param timeout_ms How long to wait for readability (-1 blocks, 0 polls, >0 waits)
 * @param interrupt_fd Optional second socket to watch; when it becomes readable the
 *                     call returns immediately with TcpRecvStatus::Interrupted (used
 *                     to break a blocking read on shutdown). RATS_INVALID_SOCKET
 *                     disables it.
 * @param status Optional output telling the reason an empty result came back; see
 *               @ref TcpRecvStatus. Set on every path, including success.
 * @return Received binary data, empty vector on timeout, interrupt, EOF or error
 */
std::vector<uint8_t> receive_tcp_data(socket_t socket, size_t buffer_size = 1024,
                                      int timeout_ms = -1,
                                      socket_t interrupt_fd = RATS_INVALID_SOCKET,
                                      TcpRecvStatus* status = nullptr);

/**
 * Send string data through a TCP socket (converts to binary)
 * @param socket The socket handle
 * @param data The string data to send
 * @return Number of bytes sent, or -1 on error
 */
int send_tcp_string(socket_t socket, const std::string& data);

// UDP Socket Functions
/**
 * Create a UDP socket and bind to a port
 * @param port The port to bind to (0 for any available port)
 * @param bind_address The interface IP address to bind to (empty for all interfaces)
 * @param af Address family (DualStack by default)
 * @param mode Whether the port may be shared with a socket that already holds it
 * @return UDP socket handle, or RATS_INVALID_SOCKET on error
 */
socket_t create_udp_socket(int port = 0, const std::string& bind_address = "",
                           AddressFamily af = AddressFamily::DualStack,
                           UdpPortMode mode = UdpPortMode::Shared);

/**
 * Send UDP data to a destination host and port
 * @param socket The UDP socket handle
 * @param data The data to send
 * @param host The destination hostname or IP address
 * @param port The destination port
 * @param af Address family matching the socket (DualStack by default)
 * @return Number of bytes sent, or -1 on error
 */
int send_udp_data(socket_t socket, const std::vector<uint8_t>& data, const std::string& host, int port,
                  AddressFamily af = AddressFamily::DualStack);

/**
 * Send UDP data to an Address. Unlike the host-string overload this does no
 * hostname resolution and no inet_pton — the destination sockaddr is filled straight
 * from the address bytes (an IPv4 address is mapped to ::ffff:x.x.x.x on a
 * DualStack/IPv6 socket). This is the hot path for engines like the DHT that already
 * hold resolved addresses.
 * @return Number of bytes sent, or -1 on error
 */
int send_udp_data(socket_t socket, const std::vector<uint8_t>& data, const Address& dest,
                  AddressFamily af = AddressFamily::DualStack);

/**
 * Send one datagram straight from a raw buffer — no std::vector, no resolution.
 *
 * The allocation-free form of send_udp_data(), for engines that emit a packet per
 * call from a reusable scratch buffer (the reliable-UDP transport builds every
 * header + payload into one stack buffer and hands it here).
 *
 * @return Bytes sent, 0 if the send would block (a full socket send buffer — the
 *         datagram is simply dropped, exactly as a congested link would), or -1 on
 *         a real error.
 */
std::ptrdiff_t send_udp_to(socket_t socket, const void* data, size_t len,
                           const Address& dest, AddressFamily af = AddressFamily::DualStack);

/**
 * Receive one datagram into a caller-owned buffer, without blocking.
 *
 * The counterpart of send_udp_to() for a socket driven by an event loop: it never
 * waits, so the caller loops until it reports "nothing left".
 *
 * @param from Filled with the sender's address on success.
 * @return Bytes received (0 is a legal empty datagram), -1 when nothing is pending
 *         (would-block) and -2 on a socket error.
 */
constexpr std::ptrdiff_t kUdpRecvWouldBlock = -1;
constexpr std::ptrdiff_t kUdpRecvError      = -2;
std::ptrdiff_t recv_udp_from(socket_t socket, void* buffer, size_t len, Address& from);

/**
 * The socket address a socket of family `af` sends or connects to `to` with: an
 * IPv4 address is written IPv4-mapped on an IPv6 or dual-stack socket.
 * @return The length used in `addr`.
 */
socklen_t to_sockaddr(const Address& to, AddressFamily af, sockaddr_storage& addr);

/// The inverse of to_sockaddr(): who a datagram or a connection came from, IPv4-mapped
/// addresses unwrapped. nullopt for a socket address that is not an IP one.
std::optional<Address> address_from_sockaddr(const sockaddr_storage& addr);

/**
 * Receive UDP data with optional timeout
 * @param socket The UDP socket handle
 * @param buffer_size Maximum number of bytes to receive
 * @param sender_peer Output parameter for the sender's peer info
 * @param timeout_ms Timeout in milliseconds (-1 for blocking, 0 for non-blocking, >0 for timeout)
 * @param interrupt_fd Optional second socket to watch; when it becomes readable the
 *                     call returns immediately with an empty vector (used to wake a
 *                     blocking receive on shutdown). RATS_INVALID_SOCKET disables it.
 * @param error_out Optional output flag distinguishing the reasons an empty vector can
 *                  mean: set to true only when select()/recvfrom() failed hard (a dead
 *                  socket, e.g. EBADF), false for a timeout, an interrupt or an empty
 *                  datagram. A polling loop needs this to tell "nothing arrived" from
 *                  "this socket will never deliver again" instead of spinning forever.
 *                  Errors that concern a signal or one destination rather than the
 *                  socket (EINTR, ECONNREFUSED / WSAECONNRESET, WSAENETRESET) count as
 *                  "nothing arrived" — same classification as recv_udp_from(). So does
 *                  a datagram larger than buffer_size on Windows (WSAEMSGSIZE).
 * @return Received data, empty vector on timeout, error or interrupt
 */
std::vector<uint8_t> receive_udp_data(socket_t socket, size_t buffer_size, Address& sender_peer,
                                      int timeout_ms = -1,
                                      socket_t interrupt_fd = RATS_INVALID_SOCKET,
                                      bool* error_out = nullptr);

// Common Socket Functions
/**
 * Close a socket
 * @param socket The socket handle to close
 * @param force If true, send RST instead of FIN (avoids TIME_WAIT)
 */
void close_socket(socket_t socket, bool force = false);

/**
 * Check if a socket is valid
 * @param socket The socket handle to check
 * @return true if valid, false otherwise
 */
bool is_valid_socket(socket_t socket);

/**
 * The length argument of one send() / recv() / sendto() / recvfrom() call: an `int` in
 * Winsock, a `size_t` elsewhere. Clamps to what one call accepts; every caller of these
 * calls already handles a short transfer. Keep the result in `auto`: the calls return `int`
 * on Windows and `ssize_t` elsewhere.
 */
#ifdef _WIN32
inline int socket_io_length(size_t n) {
    return static_cast<int>((std::min)(n, static_cast<size_t>(INT_MAX)));
}
#else
inline size_t socket_io_length(size_t n) { return n; }
#endif

/**
 * Set socket to non-blocking mode
 * @param socket The socket handle
 * @return true if successful, false otherwise
 */
bool set_socket_nonblocking(socket_t socket);

/**
 * Set socket to blocking mode
 * @param socket The socket handle
 * @return true if successful, false otherwise
 */
bool set_socket_blocking(socket_t socket);

/**
 * Connect to a socket address with timeout
 * @param socket The socket handle (should be non-blocking)
 * @param addr The socket address structure
 * @param addr_len Length of the address structure
 * @param timeout_ms Connection timeout in milliseconds
 * @return true if connected successfully, false on timeout or error
 */
bool connect_with_timeout(socket_t socket, struct sockaddr* addr, socklen_t addr_len, int timeout_ms);

/**
 * Get the port that a socket is bound to
 * @param socket The socket handle
 * @return The bound port, or 0 on error
 */
int get_bound_port(socket_t socket);

/**
 * The last socket call's failure in this thread as an Error: WSAGetLastError()
 * on Windows, errno elsewhere, with the category libdegitx derives from it. For a
 * caller that reports a failure on; read it before any other socket call.
 */
Error last_socket_error();

} // namespace librats
