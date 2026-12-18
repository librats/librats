#pragma once

// Finding other librats nodes on the local network: DNS-based service discovery (RFC 6763) over
// multicast DNS (RFC 6762).

#include "librats/core/address.h"
#include "librats/core/bytes.h"
#include "librats/core/result.h"
#include "librats/core/socket.h"
#include "librats/core/wakeup_pipe.h"
#include "librats/mdns/dns_message.h"

#include <degitx/core/random.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace librats {

// One running instance of a service, as it announced itself.
struct MdnsService {
    std::string service_name; // "rats-abc123._librats._tcp.local"
    std::string host_name;    // "my-computer.local"
    Address address;
    std::map<std::string, std::string> txt_records;
    std::chrono::steady_clock::time_point last_seen;
};

// The instances of `service_type` that `message`, sent from `sender`, says enough about to reach:
// a name, a port and an address. The address is the sender's if the records name it, or name
// none; else the first one they do.
[[nodiscard]] std::vector<MdnsService>
find_services(const dns::Message& message, std::string_view service_type, const IpAddress& sender);

// Called for every announcement heard, on the receiver's thread, until stop() returns; is_new the
// first time a name is heard. It must not call stop().
using MdnsServiceCallback = std::function<void(const MdnsService& service, bool is_new)>;

// Announces one service on the network and listens for others of its type.
class MdnsClient {
public:
    MdnsClient();
    MdnsClient(const MdnsClient&) = delete;
    MdnsClient& operator=(const MdnsClient&) = delete;
    MdnsClient(MdnsClient&&) = delete;
    MdnsClient& operator=(MdnsClient&&) = delete;
    ~MdnsClient();

    // Before start().
    void set_service_callback(MdnsServiceCallback callback);
    void set_service_type(const std::string& service_type); // "_librats._tcp.local" by default
    void set_announcement_interval(std::chrono::seconds interval);
    void set_query_interval(std::chrono::seconds interval);

    // Opens the multicast socket on UDP 5353, joins the group and listens. Running already is
    // success.
    [[nodiscard]] Status start();
    void stop();
    [[nodiscard]] bool is_running() const;

    // Announces the service now, every announcement interval, and to whoever asks. Announcing
    // already: says this from now on. Characters a name cannot have become '-', and a name is cut
    // to 63; it must be the only one of its kind on the network. Errc::invalid_argument for port
    // 0 or a TXT record DNS cannot carry, Errc::invalid_state when not running.
    [[nodiscard]] Status announce_service(const std::string& instance_name, std::uint16_t port,
                                          const std::map<std::string, std::string>& txt = {});
    void stop_announcing();
    [[nodiscard]] bool is_announcing() const;

    // Asks for services now and every query interval. Errc::invalid_state when not running.
    [[nodiscard]] Status start_discovery();
    void stop_discovery();
    [[nodiscard]] bool is_discovering() const;

    // Asks once.
    [[nodiscard]] Status query_services();

    // What was heard of, up to 1024 services. One not heard of for ten minutes is forgotten.
    [[nodiscard]] std::vector<MdnsService> get_discovered_services() const;

private:
    using Clock = std::chrono::steady_clock;

    Status create_multicast_socket();
    Status join_multicast_group();
    void close_multicast_socket();
    Status send_multicast_packet(const Bytes& packet) const;

    void receiver_loop();
    void announcer_loop();
    void querier_loop();

    // Waits until `when`. false: `active` or the client was stopped meanwhile.
    bool wait_until(Clock::time_point when, const std::atomic<bool>& active);
    // Clears `flag` so that no wait_until() on it misses that.
    void clear(std::atomic<bool>& flag);

    void handle_packet(ByteView packet, const IpAddress& sender);
    void answer_query(const dns::Message& query);
    void add_or_update_service(const MdnsService& service);
    void forget_old_services();

    std::string service_type_;
    MdnsServiceCallback service_callback_;
    std::chrono::seconds announcement_interval_{60};
    std::chrono::seconds query_interval_{30};

    std::string host_name_;
    std::optional<IpAddress> local_ip_; // IPv4, of the interface the group is joined on
    socket_t multicast_socket_ = RATS_INVALID_SOCKET;

    std::mutex announcement_mutex_;
    std::string own_name_; // of the announced service; empty before the first announcement
    Bytes announcement_;

    std::atomic<bool> running_{false};
    std::atomic<bool> announcing_{false};
    std::atomic<bool> discovering_{false};
    std::mutex stop_mutex_;
    std::condition_variable stop_cv_;
    WakeupPipe receiver_wakeup_; // ends the receiver's wait, which has no timeout
    std::thread receiver_thread_;
    std::thread announcer_thread_;
    std::thread querier_thread_;
    degitx::Xoshiro256PlusPlus rng_; // the receiver's: how long to wait before an answer

    mutable std::mutex services_mutex_;
    std::map<std::string, MdnsService> discovered_services_;
};

} // namespace librats
