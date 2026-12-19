#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include "librats/core/socket.h"
#include "test_address.h"
#include <chrono>
#include <cstring>
#include <thread>
#include <vector>

using namespace librats;

class SocketTest : public ::testing::Test {
protected:
    void SetUp() override {
        ASSERT_TRUE(init_socket_library());
    }
    
    void TearDown() override {
        cleanup_socket_library();
    }
};

// Test socket library initialization
TEST_F(SocketTest, InitializationTest) {
    // Should already be initialized in SetUp
    EXPECT_TRUE(true);
}

// Test Peer structure
TEST_F(SocketTest, PeerTest) {
    Address peer1 = make_address("127.0.0.1", 8080);
    EXPECT_EQ(peer1.ip.to_string(), "127.0.0.1");
    EXPECT_EQ(peer1.port, 8080);
    
    Address peer2 = make_address("127.0.0.1", 8080);
    EXPECT_EQ(peer1, peer2);
    
    Address peer3 = make_address("127.0.0.1", 8081);
    EXPECT_NE(peer1, peer3);
}

// Test socket validity check
TEST_F(SocketTest, SocketValidityTest) {
    socket_t valid_socket = create_tcp_server(0);  // Use port 0 for automatic port assignment
    EXPECT_TRUE(is_valid_socket(valid_socket));
    
    close_socket(valid_socket);
    
    socket_t invalid_socket = RATS_INVALID_SOCKET;
    EXPECT_FALSE(is_valid_socket(invalid_socket));
}

// Test TCP server creation with AddressFamily
TEST_F(SocketTest, TCPServerCreationTest) {
    // Test dual-stack server (default)
    socket_t server = create_tcp_server(0);
    EXPECT_TRUE(is_valid_socket(server));
    close_socket(server);
    
    // Test IPv4 server
    socket_t server_v4 = create_tcp_server(0, 5, "", AddressFamily::IPv4);
    EXPECT_TRUE(is_valid_socket(server_v4));
    close_socket(server_v4);
    
    // Test IPv6 server
    socket_t server_v6 = create_tcp_server(0, 5, "", AddressFamily::IPv6);
    EXPECT_TRUE(is_valid_socket(server_v6));
    close_socket(server_v6);
}

// A port another listener holds is refused, on Windows too: SO_REUSEADDR there
// would let the second bind succeed and the two split the incoming connections.
TEST_F(SocketTest, TcpServerRefusesAPortAnotherListenerHolds) {
    socket_t held = create_tcp_server(0, 5, "127.0.0.1", AddressFamily::IPv4);
    ASSERT_TRUE(is_valid_socket(held));
    const int port = get_bound_port(held);
    ASSERT_GT(port, 0);

    socket_t second = create_tcp_server(port, 5, "127.0.0.1", AddressFamily::IPv4);
    EXPECT_FALSE(is_valid_socket(second)) << "a second listener took a taken port";
    if (is_valid_socket(second)) close_socket(second);
    close_socket(held);
}

// The other half: a listener comes back on its port at once, though a connection
// it accepted and closed first still waits out TIME_WAIT on it — what a node
// restarted on its configured port meets.
TEST_F(SocketTest, TcpServerRebindsAPortItsClosedConnectionsWaitOn) {
    socket_t server = create_tcp_server(0, 5, "127.0.0.1", AddressFamily::IPv4);
    ASSERT_TRUE(is_valid_socket(server));
    const int port = get_bound_port(server);
    ASSERT_GT(port, 0);

    socket_t accepted = RATS_INVALID_SOCKET;
    std::thread server_thread([&]() { accepted = accept_client(server); });
    socket_t client = create_tcp_client("127.0.0.1", port, 2000);
    ASSERT_TRUE(is_valid_socket(client));
    server_thread.join();
    ASSERT_TRUE(is_valid_socket(accepted));

    // The server's side closes first, so the TIME_WAIT is on the listener's port.
    close_socket(accepted);
    TcpRecvStatus status = TcpRecvStatus::Data;
    receive_tcp_data(client, 1024, 2000, RATS_INVALID_SOCKET, &status);
    EXPECT_EQ(status, TcpRecvStatus::Closed);
    close_socket(client);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));  // the last FIN in
    close_socket(server);

    socket_t again = create_tcp_server(port, 5, "127.0.0.1", AddressFamily::IPv4);
    EXPECT_TRUE(is_valid_socket(again)) << "a listener could not come back on its port";
    if (is_valid_socket(again)) close_socket(again);
}

// Test UDP socket creation with AddressFamily
TEST_F(SocketTest, UDPSocketCreationTest) {
    // Test dual-stack UDP socket
    socket_t udp_socket = create_udp_socket(0);
    EXPECT_TRUE(is_valid_socket(udp_socket));
    close_socket(udp_socket);
    
    // Test IPv4 UDP socket
    socket_t udp_v4 = create_udp_socket(0, "", AddressFamily::IPv4);
    EXPECT_TRUE(is_valid_socket(udp_v4));
    close_socket(udp_v4);
    
    // Test IPv6 UDP socket
    socket_t udp_v6 = create_udp_socket(0, "", AddressFamily::IPv6);
    EXPECT_TRUE(is_valid_socket(udp_v6));
    close_socket(udp_v6);
}

// A datagram port is not implicitly shareable, and a caller that says so is obeyed.
//
// The three tests below pin the behaviour that decides whether the BitTorrent uTP
// mux and the DHT can both claim the torrent port. They used to both succeed and
// then silently split the arriving datagrams between them, which reads at every
// layer above as unexplained packet loss on both.
TEST_F(SocketTest, ExclusiveUdpBindRefusesAPortSomebodyElseHolds) {
    socket_t held = create_udp_socket(0, "127.0.0.1", AddressFamily::IPv4);
    ASSERT_TRUE(is_valid_socket(held));
    const int port = get_bound_port(held);
    ASSERT_GT(port, 0);

    socket_t second = create_udp_socket(port, "127.0.0.1", AddressFamily::IPv4,
                                        UdpPortMode::Exclusive);
    EXPECT_FALSE(is_valid_socket(second))
        << "an Exclusive bind took a port another socket is already serving";
    if (is_valid_socket(second)) close_socket(second);
    close_socket(held);
}

// The other half of the contract: Exclusive must not be a bind that always fails.
TEST_F(SocketTest, ExclusiveUdpBindTakesAFreePort) {
    // Learn a port that is free by binding and releasing it. Racy in principle,
    // which is why the assertion below is only about the mode, not the number.
    socket_t probe = create_udp_socket(0, "127.0.0.1", AddressFamily::IPv4);
    ASSERT_TRUE(is_valid_socket(probe));
    const int port = get_bound_port(probe);
    close_socket(probe);

    socket_t s = create_udp_socket(port, "127.0.0.1", AddressFamily::IPv4,
                                   UdpPortMode::Exclusive);
    ASSERT_TRUE(is_valid_socket(s));
    EXPECT_EQ(get_bound_port(s), port);
    close_socket(s);

    // Port 0 is exclusive by construction — the kernel does not hand out a port it
    // has already given away — so the mode must not get in the way of an ephemeral
    // bind either.
    socket_t eph = create_udp_socket(0, "127.0.0.1", AddressFamily::IPv4,
                                     UdpPortMode::Exclusive);
    EXPECT_TRUE(is_valid_socket(eph));
    close_socket(eph);
}

// And the reverse direction: once a socket has claimed a port exclusively, a later
// Shared bind must not be able to take it away. Only Windows can enforce this (via
// SO_EXCLUSIVEADDRUSE); elsewhere a plain bind already refuses to share a unicast
// datagram port, so the expectation holds for a different reason.
TEST_F(SocketTest, AnExclusivelyHeldUdpPortCannotBeSharedAfterwards) {
    socket_t probe = create_udp_socket(0, "127.0.0.1", AddressFamily::IPv4);
    ASSERT_TRUE(is_valid_socket(probe));
    const int port = get_bound_port(probe);
    close_socket(probe);

    socket_t owner = create_udp_socket(port, "127.0.0.1", AddressFamily::IPv4,
                                       UdpPortMode::Exclusive);
    ASSERT_TRUE(is_valid_socket(owner));

    socket_t sharer = create_udp_socket(port, "127.0.0.1", AddressFamily::IPv4,
                                        UdpPortMode::Shared);
    EXPECT_FALSE(is_valid_socket(sharer))
        << "a Shared bind took a port held exclusively";
    if (is_valid_socket(sharer)) close_socket(sharer);
    close_socket(owner);
}

// A bounded receive must be able to say WHY it came back empty: "nothing yet"
// and "the peer hung up" are the difference between waiting again and giving up,
// and a reader with a deadline (see util/http.cpp) is built on that distinction.
TEST_F(SocketTest, ReceiveTcpDataReportsTimeoutThenClose) {
    socket_t server = create_tcp_server(0, 4, "127.0.0.1", AddressFamily::IPv4);
    ASSERT_TRUE(is_valid_socket(server));
    const int port = get_bound_port(server);
    ASSERT_GT(port, 0);

    socket_t accepted = RATS_INVALID_SOCKET;
    std::thread server_thread([&]() { accepted = accept_client(server); });

    socket_t client = create_tcp_client("127.0.0.1", port, 2000);
    ASSERT_TRUE(is_valid_socket(client));
    server_thread.join();
    ASSERT_TRUE(is_valid_socket(accepted));

    // Nobody sent anything: the wait expires and says so, instead of blocking.
    const auto start = std::chrono::steady_clock::now();
    TcpRecvStatus status = TcpRecvStatus::Data;
    auto data = receive_tcp_data(client, 1024, 200, RATS_INVALID_SOCKET, &status);
    const auto waited = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - start).count();
    EXPECT_TRUE(data.empty());
    EXPECT_EQ(status, TcpRecvStatus::Timeout);
    EXPECT_GE(waited, 150);

    // Real data outranks the deadline.
    EXPECT_GT(send_tcp_string(accepted, "hi"), 0);
    data = receive_tcp_data(client, 1024, 2000, RATS_INVALID_SOCKET, &status);
    EXPECT_EQ(status, TcpRecvStatus::Data);
    EXPECT_EQ(std::string(data.begin(), data.end()), "hi");

    // An orderly hang-up is Closed, not Error — it is how a length-less HTTP body ends.
    close_socket(accepted);
    data = receive_tcp_data(client, 1024, 2000, RATS_INVALID_SOCKET, &status);
    EXPECT_TRUE(data.empty());
    EXPECT_EQ(status, TcpRecvStatus::Closed);

    close_socket(client);
    close_socket(server);
}

// Test TCP client-server communication
TEST_F(SocketTest, TCPClientServerCommunicationTest) {
    // Create server
    socket_t server = create_tcp_server(0);
    ASSERT_TRUE(is_valid_socket(server));
    
    // Get the actual port the server is listening on
    int port = get_bound_port(server);
    ASSERT_GT(port, 0);
    
    // Test connection in separate thread
    std::thread server_thread([&]() {
        socket_t client = accept_client(server);
        EXPECT_TRUE(is_valid_socket(client));
        
        if (is_valid_socket(client)) {
            auto received = receive_tcp_data(client);
            std::string received_str(received.begin(), received.end());
            EXPECT_EQ(received_str, "Hello Server!");
            
            int sent = send_tcp_string(client, "Hello Client!");
            EXPECT_GT(sent, 0);
            
            close_socket(client);
        }
    });
    
    // Give server time to start listening
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    
    // Create client and connect
    socket_t client = create_tcp_client("127.0.0.1", port);
    ASSERT_TRUE(is_valid_socket(client));
    
    // Send data
    int sent = send_tcp_string(client, "Hello Server!");
    EXPECT_GT(sent, 0);
    
    // Receive response
    auto response = receive_tcp_data(client);
    std::string response_str(response.begin(), response.end());
    EXPECT_EQ(response_str, "Hello Client!");
    
    close_socket(client);
    server_thread.join();
    close_socket(server);
}

// Test get peer address
TEST_F(SocketTest, GetPeerAddressTest) {
    socket_t server = create_tcp_server(0);
    ASSERT_TRUE(is_valid_socket(server));
    
    int port = get_bound_port(server);
    ASSERT_GT(port, 0);
    
    std::thread server_thread([&]() {
        socket_t client = accept_client(server);
        if (is_valid_socket(client)) {
            const auto peer = get_peer_address(client);
            ASSERT_TRUE(peer);
            EXPECT_EQ(peer->ip, IpAddress::v4(127, 0, 0, 1));
            close_socket(client);
        }
    });
    
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    
    socket_t client = create_tcp_client("127.0.0.1", port);
    ASSERT_TRUE(is_valid_socket(client));
    
    close_socket(client);
    server_thread.join();
    close_socket(server);
}

// Test get_bound_port
TEST_F(SocketTest, GetBoundPortTest) {
    socket_t server = create_tcp_server(0);
    ASSERT_TRUE(is_valid_socket(server));
    
    int port = get_bound_port(server);
    EXPECT_GT(port, 0);
    EXPECT_LE(port, 65535);
    
    close_socket(server);
    
    // Test with UDP socket
    socket_t udp = create_udp_socket(0);
    ASSERT_TRUE(is_valid_socket(udp));
    
    int udp_port = get_bound_port(udp);
    EXPECT_GT(udp_port, 0);
    EXPECT_LE(udp_port, 65535);
    
    close_socket(udp);
}

// Test non-blocking socket
TEST_F(SocketTest, NonBlockingSocketTest) {
    socket_t socket = create_tcp_server(0);
    ASSERT_TRUE(is_valid_socket(socket));
    
    bool result = set_socket_nonblocking(socket);
    EXPECT_TRUE(result);
    
    close_socket(socket);
}

// Test socket close
TEST_F(SocketTest, SocketCloseTest) {
    socket_t socket = create_tcp_server(0);
    ASSERT_TRUE(is_valid_socket(socket));
    
    close_socket(socket);
    
    // After closing, socket should be invalid
    // Note: We can't easily test this without platform-specific code
    // as the socket value might be reused
}

// Test invalid operations
TEST_F(SocketTest, InvalidOperationsTest) {
    socket_t invalid_socket = RATS_INVALID_SOCKET;
    
    // Test sending to invalid socket
    int result = send_tcp_string(invalid_socket, "test");
    EXPECT_LE(result, 0);  // Should fail
    
    // Test receiving from invalid socket
    auto data = receive_tcp_data(invalid_socket);
    EXPECT_TRUE(data.empty());  // Should return empty
    
    // Test getting peer address from invalid socket
    EXPECT_FALSE(get_peer_address(invalid_socket));
}

// Test edge cases
TEST_F(SocketTest, EdgeCasesTest) {
    // Test creating server on invalid port
    socket_t server = create_tcp_server(-1);
    EXPECT_FALSE(is_valid_socket(server));
    
    // Test creating client with invalid host
    socket_t client = create_tcp_client("invalid.host.example", 80);
    EXPECT_FALSE(is_valid_socket(client));
    
    // Test creating client with invalid port
    socket_t client2 = create_tcp_client("127.0.0.1", -1);
    EXPECT_FALSE(is_valid_socket(client2));
}

// A datagram that does not fit is that datagram's problem: on Windows it used to be reported as a
// dead socket, and ten of them in a row stopped mDNS for good.
TEST_F(SocketTest, UdpDatagramLargerThanTheBufferIsNotASocketError) {
    const socket_t receiver = create_udp_socket(0, "127.0.0.1", AddressFamily::IPv4);
    const socket_t sender = create_udp_socket(0, "127.0.0.1", AddressFamily::IPv4);
    ASSERT_TRUE(is_valid_socket(receiver) && is_valid_socket(sender));
    sockaddr_storage bound{};
    socklen_t bound_size = sizeof(bound);
    ASSERT_EQ(getsockname(receiver, reinterpret_cast<sockaddr*>(&bound), &bound_size), 0);
    const Address to = address_from_sockaddr(bound).value();

    ASSERT_EQ(send_udp_data(sender, Bytes(2000, 1), to, AddressFamily::IPv4), 2000);
    ASSERT_EQ(send_udp_data(sender, Bytes(50, 2), to, AddressFamily::IPv4), 50);
    Address from;
    bool failed = true;
    const Bytes first = receive_udp_data(receiver, 100, from, 2000, RATS_INVALID_SOCKET, &failed);
    EXPECT_FALSE(failed);
    EXPECT_LE(first.size(), 100u);  // nothing on Windows, cut short elsewhere
    EXPECT_EQ(receive_udp_data(receiver, 100, from, 2000, RATS_INVALID_SOCKET, &failed), Bytes(50, 2));
    EXPECT_FALSE(failed);

    close_socket(sender);
    close_socket(receiver);
}
