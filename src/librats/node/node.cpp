#include "librats/node/node.h"
#include "librats/core/handlers.h"
#include "librats/core/log.h"
#include "librats/core/network.h"
#include "librats/core/socket.h"   // init_socket_library, for the modules still on it
#include "librats/node/circuit_service.h"
#include "librats/node/dial_service.h"
#include "librats/node/dialer.h"
#include "librats/node/host_events.h"
#include "librats/node/identify.h"
#include "librats/node/reflexive_probe.h"
#include "librats/peer/peer_table.h"
#include "librats/security/handshaker.h"
#include "librats/security/identity.h"
#include "librats/security/noise_security.h"
#include "librats/security/plaintext_security.h"
#include "librats/subsystems/message_json.h"
#include "librats/transport/connection.h"
#include "librats/transport/reactor_pool.h"
#include "librats/util/network_monitor.h"
#include "librats/wire/message_router.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/core/assert.hpp>
#include <degitx/core/version.hpp>
#include <degitx/crypto/blake2.hpp>
#include <degitx/sys/file.hpp>
#include <degitx/sys/paths.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <format>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace librats {

// What a Node is made of. It is what the reactors report to, and publishes the two
// services that reach into the transport; none of it shows in node.h.
class Node::Impl final : public ConnectionDelegate, public DialService, public CircuitService {
public:
    Impl(Node& node, NodeConfig config);

    Status start();
    void   stop();

    void   connect(const std::string& host, uint16_t port);
    size_t standbys() const;
    std::optional<Peer>  peer(const PeerId& id);
    std::vector<Address> observed_addresses() const;
    bool   peer_writable(const PeerId& id) const;
    void   set_send_ceiling(const PeerId& id, uint64_t bits_per_second);

    // — DialService: dial one endpoint over one wire, bypassing the transport race
    //   (see node/dial_service.h; used by hole punching) —
    Status dial_direct(const Address& addr, TransportKind kind,
                     const DialProfile& profile) override;

    // — CircuitService: make a relayed byte stream an ordinary peer connection
    //   (see node/circuit_service.h; used by the relay module) —
    Result<PeerRoute>        adopt_circuit(const PeerId& carrier, std::unique_ptr<Link> link,
                                           ConnRole role, bool connected) override;
    void                     wake_circuit(PeerRoute route, IoEvents events) override;
    void                     close_circuit(PeerRoute route, CloseReason reason) override;
    Result<PeerRoute>        dial_relayed(const PeerId& carrier, uint64_t cid,
                                          ForwardedCircuit circuit) override;
    Result<PeerRoute>        expect_relayed(const PeerId& carrier, uint64_t cid,
                                            ForwardedCircuit circuit) override;
    Status                   forward_datagrams(const PeerId& dialer, const PeerId& responder,
                                               uint64_t cid,
                                               std::shared_ptr<std::atomic<uint64_t>> bytes,
                                               uint64_t rate, uint64_t burst) override;
    void                     stop_forwarding(uint64_t cid) override;

    // ConnectionDelegate (reactor thread)
    bool admit_inbound() override;
    void on_established(Connection& conn) override;
    void on_frame(Connection& conn, const Frame& frame) override;
    void on_closed(Connection& conn, CloseReason reason) override;
    void on_writable_changed(Connection& conn, bool writable) override;
    void on_path_sample(Connection& conn, const PathStats& stats) override;
    void on_moved(Connection& conn) override;
    void on_live_outcome(Connection& conn, const LiveOutcome& outcome) override;
    void on_dial_aborted(uint8_t reactor_index, ConnId id,
                         const std::string& host, uint16_t port) override;

    /// Stop the first `started` subsystems, in reverse, and let no handler of any of
    /// them run from here on.
    void stop_subsystems(size_t started);
    /// Open the listeners the config asks for, keeping both transports on one
    /// port, and give them to the first reactor. Sets listen_port_/transports_.
    Status open_listeners();
    /// Close every connection and socket and join the reactors: the network half of
    /// stop(), and of undoing a start() that a subsystem failed.
    void close_network();
    /// Report a target every dial attempt failed on (called by the Dialer).
    void report_dial_failed(const std::string& host, uint16_t port);
    /// The route to `id` when it is a peer reached directly over UDP.
    std::optional<PeerRoute> datagram_route(const PeerId& id) const;

    Peer make_peer(const PeerId& id, PeerRoute route) { return Peer(id, route, node_); }
    /// Queue one message on a peer's route, from any thread. `dest.in_transit` is
    /// charged for it already.
    void route_send(const PeerId& to, const PeerTable::Destination& dest, FrameHeader header,
                    Bytes payload, SendOptions options);
    /// Whether `to`, seen at `dest`, takes more. After a "no", on_peer_writable
    /// follows as soon as it does, or the peer is gone.
    bool has_room(const PeerId& to, const PeerTable::Destination& dest) const;
    /// On a reactor thread, when what is on its way to a peer became less or the peer
    /// moved to another link: tells on_peer_writable if somebody waits for that.
    void report_opening(const PeerId& id);
    /// The send behind both public overloads.
    bool send_to(const PeerId& to, FrameHeader header, ByteView payload, SendOptions options);
    bool broadcast_all(FrameHeader header, ByteView payload, SendOptions options);
    /// Bytes a peer may have queued (in the connection) or in transit to its
    /// reactor before send() starts answering "no room". Derived from the same
    /// config knob that sets the hard limit, so the two cannot drift apart.
    size_t send_low_water() const noexcept;
    void route_close(PeerRoute route);
    /// Close a link the peer has another for (CloseReason::DuplicateConn).
    void close_duplicate(PeerRoute route);
    /// Hand a connection that now carries a peer's traffic what goes with the
    /// peer: its in-transit counter and its send ceiling. Reactor thread.
    void take_up(Connection& conn);

    // — standby: a duplicate held in case the link it lost to has gone dead —
    /// Hold `route`, a connection the peer table turned down, as the peer's
    /// standby, in place of any it had.
    void hold_standby(const PeerInfo& info, PeerRoute route);
    /// Look at the peer's live link in kStandbyCheck, on its reactor.
    void watch_standby(const PeerId& id, uint64_t watch);
    /// The look itself: the live link gone unanswered hands over to the
    /// standby; the standby past its time is closed. On reactor `reactor`.
    void check_standby(const PeerId& id, uint8_t reactor, uint64_t watch);
    /// The peer's standby takes the place of its live link, `from`; closed
    /// unless it is closing already. Whether there was one to.
    bool take_over(const PeerId& id, PeerRoute from, bool close_from);

    // — identify: how peers learn each other's dialable addresses (reactor thread) —
    void                 send_identify(Connection& conn);            ///< on establish
    void                 handle_identify(Connection& conn, const Frame& frame);  ///< Control frame
    std::vector<Address> advertised_addresses() const;              ///< our dialable addrs (sent in identify)
    void                 rebuild_advertised_addresses(const std::vector<IpAddress>& local_ips);
    void                 record_observed_address(const Address& addr);
    /// Whether `addr` is an endpoint this node holds itself — i.e. a peer reporting
    /// it saw us there saw no NAT in between. Compares against the advertised set.
    bool                 is_own_endpoint(const Address& addr) const;

    void start_network_monitor();   ///< spin up the monitor + maintenance thread
    void stop_network_monitor();    ///< stop the monitor, drain + join maintenance
    void maintenance_loop();        ///< off-monitor thread: emits NetworkChanged

    Node&                             node_;        ///< the facade, as subsystems and handlers see it
    NodeConfig                        config_;
    Identity                          identity_;
    std::unique_ptr<SecurityProvider> security_;
    PeerTable                     peers_;
    MessageRouter                     router_;
    EventBus                          events_;      ///< host/cross-module notifications
    ServiceRegistry                   services_;    ///< capability lookup between modules
    Runtime                           runtime_;     ///< the first reactor's loop and the pool, for the subsystems
    std::unique_ptr<ReactorPool>      reactors_;
    std::unique_ptr<Dialer>           dialer_;      ///< transport choice + fallback race

    struct Attached {
        std::unique_ptr<Subsystem> subsystem;
        HandlerGate                gate;  ///< for what attach() registered: open while it runs
    };
    std::vector<std::unique_ptr<Attached>> subsystems_;
    /// How many of subsystems_ have been attached. What attach() registers
    /// (handlers, event subscriptions, services) lives as long as the node, so a
    /// restart must not attach again — only one added since the last start.
    size_t                                 attached_ = 0;

    // Host network-change watch. The monitor signals on its own thread; the
    // maintenance thread does the (possibly blocking) EventBus emit off it, so
    // subscribers may run slow recovery without stalling change detection.
    std::unique_ptr<NetworkMonitor> monitor_;
    std::thread                     maintenance_thread_;
    std::mutex                      maintenance_mutex_;
    std::condition_variable         maintenance_cv_;
    std::vector<IpAddress>          pending_addresses_;
    bool                            maintenance_pending_ = false;
    bool                            maintenance_stop_    = false;

    uint16_t            listen_port_   = 0;   ///< bound by both transports
    uint8_t             transports_    = 0;   ///< PeerTransports bitmask actually running
    std::atomic<bool>   running_{false};
    std::atomic<size_t> max_peers_{0};  ///< established-peer cap; 0 = unlimited

    HandlerList<const Peer&>                     peer_connected_;
    HandlerList<const PeerId&, CloseReason>      peer_disconnected_;
    HandlerList<const Address&>                  dial_failed_;
    HandlerList<const Peer&>                     peer_writable_;
    HandlerList<const Peer&>                     peer_rerouted_;
    HandlerList<const Peer&>                     peer_moved_;
    HandlerList<const Peer&, const PathStats&>   peer_path_;
    HandlerList<const Peer&, const LiveOutcome&> live_outcome_;

    // Standbys by peer: what a duplicate connection the peer table turned down
    // is, while it is held (hold_standby).
    struct Standby {
        PeerInfo                              info;
        PeerRoute                             route;
        std::chrono::steady_clock::time_point until;
        uint64_t                              watch = 0;  ///< its check_standby() chain
    };
    mutable std::mutex                                       standby_mutex_;
    std::unordered_map<PeerId, Standby, PeerId::Hash>       standbys_;
    uint64_t                                                 standby_watches_ = 0;

    // Send ceilings by peer (set_send_ceiling), for the link that carries it now
    // and any it moves to.
    mutable std::mutex                                       ceilings_mutex_;
    std::unordered_map<PeerId, uint64_t, PeerId::Hash>      ceilings_;

    // Our own addresses as peers observe us (their reported IP + our listen port).
    mutable std::mutex   observed_mutex_;
    std::vector<Address> observed_addresses_;

    // The datagram half of the same knowledge, which is a different thing: what a
    // peer sees on a UDP link is our NAT's mapping of the one shared socket, port
    // included, and several peers' views of it are what say whether that mapping is
    // stable enough to punch through. Published as ExternalAddressService.
    NatStatus            nat_status_;
    // And asked of STUN, from that socket, before any peer has said: published as
    // ReflexiveAddressService.
    ReflexiveProbe       reflexive_;

    // The dialable addresses we advertise to peers in identify. Derived from local
    // interfaces (and, in future, promoted observed addresses). Rebuilt once at
    // start() and on NetworkMonitor changes — never re-enumerated per connection,
    // since interface enumeration is a syscall and the send path is hot.
    mutable std::mutex   advertised_mutex_;
    std::vector<Address> advertised_addresses_;
};

namespace {

// A duplicate connection the peer table turns down is held this long rather
// than closed at once: the link it lost to may be one gone dead — its peer
// moved, and has not been heard since (PathStats::answers) — which it then
// takes the place of. That link is looked at this often meanwhile.
constexpr auto kStandbyFor   = std::chrono::seconds(5);
constexpr auto kStandbyCheck = std::chrono::milliseconds(250);

// Nothing near this size is an identity key (32 bytes).
constexpr std::size_t kMaxKeyFileSize = 4096;

/// What the listening sockets are bound to.
struct BindTarget {
    IpAddress     ip;
    AddressFamily family = AddressFamily::DualStack;
};

/// From NodeConfig::bind_address. The IPv6 wildcard, which no address at all means
/// too, is one socket for both families, so the node is reachable over either; any
/// other address pins one interface, and with it one family.
Result<BindTarget> bind_target(const std::string& address) {
    if (address.empty()) return BindTarget{IpAddress::any(IpFamily::v6), AddressFamily::DualStack};
    const auto ip = IpAddress::parse(address);
    if (!ip) return Error{ip.error()}.with_context("the bind address");
    if (ip->is_v4()) return BindTarget{*ip, AddressFamily::IPv4};
    return BindTarget{*ip, ip->is_unspecified() ? AddressFamily::DualStack : AddressFamily::IPv6};
}

/// Whether a bind failed over the port itself, so that another one may do.
bool is_port_unavailable(const Error& error) {
#ifdef _WIN32
    // Not "denied" in the POSIX sense: how Windows refuses a port inside a reserved
    // range (the blocks Hyper-V, WinNAT and WSL2 carve out of the ephemeral one) or
    // held exclusively by another process. The ranges differ between TCP and UDP, so
    // a port one of them was given can be refused to the other.
    if (error == Errc::permission_denied) return true;
#endif
    return error == Errc::address_in_use;
}

std::unique_ptr<SecurityProvider> make_security(const NodeConfig& cfg, const Identity& id) {
    if (cfg.security == NodeConfig::Security::Noise)
        return std::make_unique<NoiseSecurity>(id, cfg.protocol);
    return std::make_unique<PlaintextSecurity>(id, cfg.protocol);
}

// Load the identity kept in <data_dir>/identity.key, or generate one and keep it
// there. An empty data_dir means ephemeral (fresh identity each run).
Identity load_or_create_identity(const std::string& data_dir) {
    if (data_dir.empty()) return Identity::generate();

    const std::string key_path = degitx::sys::join_path(data_dir, "identity.key");
    if (const auto key = degitx::sys::read_file(key_path, kMaxKeyFileSize)) {
        if (key->size() == NOISE_DH_SIZE)
            return Identity::from_private_key(ByteView(*key).data());
        DEGITX_LOG_WARN(kLogNode, "'{}' is not an identity key; replacing it", key_path);
    } else if (key == Errc::limit_exceeded) {
        DEGITX_LOG_WARN(kLogNode, "'{}' is not an identity key; replacing it", key_path);
    } else if (key != Errc::not_found) {
        // There is a key, only not for us right now (its permissions, the disk). A new one in
        // its place would change who this node is for good: run as somebody else this once.
        DEGITX_LOG_ERROR(kLogNode, "Running under a temporary identity: {}",
                         key.error().message());
        return Identity::generate();
    }

    Identity identity = Identity::generate();
    const std::string_view key(reinterpret_cast<const char*>(identity.static_keypair.private_key),
                               NOISE_DH_SIZE);
    Status saved = degitx::sys::create_directories(data_dir);
    if (saved) saved = degitx::sys::write_file_atomic(key_path, key, degitx::sys::FileAccess::owner_only);
    if (!saved)
        DEGITX_LOG_WARN(kLogNode, "The identity will not survive a restart: {}",
                        saved.error().message());
    return identity;
}

/// The datagram transport's limits, as the node is configured (0 = default).
UdpMuxLimits udp_limits_for(const NodeConfig& config, const Identity& identity) {
    UdpMuxLimits limits;
    if (config.udp_receive_window != 0) limits.receive_window = config.udp_receive_window;
    if (config.udp_receive_budget != 0) limits.receive_budget = config.udp_receive_budget;
    if (config.udp_idle_timeout.count() != 0) limits.idle_timeout = config.udp_idle_timeout;
    // Stateless resets are keyed by something that survives a restart, so a node
    // that comes back on the same port can still tell its old peers it has
    // forgotten them — instead of leaving them to time out. One-way, and bound to
    // its purpose, so nothing about the identity key can be learnt from a token.
    degitx::crypto::Blake2s hash;
    hash.update(std::as_bytes(std::span{identity.static_keypair.private_key}));
    hash.update("librats stateless reset");
    const degitx::crypto::Blake2s::Digest key = hash.finish();
    std::memcpy(limits.reset_key.data(), key.data(), limits.reset_key.size());
    return limits;
}

/// librats and the libdegitx it was compiled against must come from one
/// build. A program that links a second, different copy of libdegitx still links
/// (each symbol resolves to whichever archive the linker met first), and librats
/// would then run on code its headers do not describe. Always on: a wrong package
/// is not a debug-only problem.
void check_degitx_build() {
    DEGITX_CHECK_MSG(degitx::library_version() == degitx::kVersion,
                     "librats was compiled against libdegitx {}.{}.{} but is linked with {}",
                     degitx::kVersion.major, degitx::kVersion.minor, degitx::kVersion.patch,
                     degitx::library_version_string());
}

} // namespace

Node::Impl::Impl(Node& node, NodeConfig config)
    : node_(node),
      config_(std::move(config)),
      identity_(load_or_create_identity(config_.data_dir)),
      security_(make_security(config_, identity_)),
      reactors_(std::make_unique<ReactorPool>(config_.reactor_threads, *this, *security_)),
      reflexive_([this](const Address& to, Bytes datagram) {
          if (!running_.load() || !reactors_->has_udp()) return false;
          reactors_->first().send_foreign_datagram(to, std::move(datagram));
          return true;
      }) {
    check_degitx_build();
    max_peers_.store(config_.max_peers, std::memory_order_relaxed);

    DialPolicy policy;
    policy.preferred      = config_.preferred_transport;
    policy.allow_tcp      = config_.enable_tcp;
    policy.allow_udp      = config_.enable_udp;
    policy.fallback_delay = std::chrono::milliseconds(config_.transport_fallback_ms);
    dialer_ = std::make_unique<Dialer>(*reactors_, policy,
                                       [this](const std::string& host, uint16_t port) {
                                           report_dial_failed(host, port);
                                       });

    // Published here rather than in start(): a subsystem resolves what it needs
    // during attach(), which runs before start(), and all of these are node state
    // that exists from construction. None extends Node's public surface — they
    // are narrow capabilities a module asks for by interface (see
    // node/dial_service.h, node/nat_status.h).
    services_.provide<DialService>(this);
    services_.provide<CircuitService>(this);
    services_.provide<ExternalAddressService>(&nat_status_);
    services_.provide<ReflexiveAddressService>(&reflexive_);
}

// ── Lifecycle ───────────────────────────────────────────────────────────────

Status Node::Impl::open_listeners() {
    // Attempts at finding a port that is free for BOTH transports. A clash
    // between the two is unlikely (TCP and UDP have separate port spaces) but it
    // is not impossible, and silently landing on mismatched ports would make
    // every address this node advertises half-wrong. The same attempts cover a
    // configured port that some other process already holds: attempt N tries
    // listen_port + N, so one squatter on the default port does not leave the
    // host without a node.
    constexpr int kBindAttempts = 5;

    const auto bound = bind_target(config_.bind_address);
    if (!bound) return bound.error();
    const bool listen_tcp = config_.enable_listen && config_.enable_tcp;
    const bool listen_udp = config_.enable_listen && config_.enable_udp;
    const bool dual_stack = bound->family == AddressFamily::DualStack;
    degitx::async::EventLoop& loop = reactors_->first().loop();

    using degitx::net::TcpListener;
    using degitx::net::UdpSocket;
    const auto open_tcp = [&](uint16_t port) {
        return TcpListener::listen(loop, Address{bound->ip, port}, {.dual_stack = dual_stack});
    };
    // Never shared: every peer's datagrams come to this one socket, and on a port
    // another socket already serves a shared bind would succeed and hear nothing.
    const auto open_udp = [&](uint16_t port) {
        return UdpSocket::bind(loop, Address{bound->ip, port},
                               {.dual_stack = dual_stack, .offload = config_.udp_offload});
    };
    const auto listen_on = [&](UdpSocket socket) {
        reactors_->first().listen_udp(std::move(socket), bound->family, config_.congestion_control,
                                      udp_limits_for(config_, identity_));
    };

    if (config_.enable_listen && !listen_tcp && !listen_udp)
        return Error{Errc::invalid_argument, "enable_listen is set but neither TCP nor UDP is enabled"};

    if (!config_.enable_listen) {
        // Dial-only. TCP needs no socket up front, but the datagram transport
        // still wants its one shared socket — that single socket is what gives
        // every peer one NAT mapping instead of one each. It just does not need a
        // predictable port, since nobody dials us.
        if (!config_.enable_udp) return {};
        if (auto udp = open_udp(0)) listen_on(*std::move(udp));
        else
            DEGITX_LOG_WARN(kLogNode, "{}; dials will fall back to TCP", udp.error().message());
        return {};
    }

    for (int attempt = 0; attempt < kBindAttempts; ++attempt) {
        // Going round again closes what this attempt had opened.
        UdpSocket   udp;
        TcpListener tcp;

        // Walk upward from the configured port; an ephemeral one is re-requested
        // as 0 each time, since the kernel picks a different port on its own.
        const int candidate = config_.listen_port == 0 ? 0 : config_.listen_port + attempt;
        if (candidate > 65535) break;
        uint16_t port = static_cast<uint16_t>(candidate);

        // Which socket names the port, and which one has to accept the name.
        //
        // Whichever binds second is the one that can be refused: the kernel only
        // ever hands out a port that is free for the protocol it is allocating
        // for, and the two protocols have separate port spaces. So the order is a
        // choice of which refusal to face, and the sides are not symmetric.
        //
        // The stream socket names it first, because the scarcity is on its side.
        // Both draw from the same ephemeral range, but every outbound TCP
        // connection on the host holds a source port in it, and goes on holding
        // it through TIME_WAIT after it closes; a busy machine keeps tens of
        // thousands there, and nearly nothing competes for the UDP half of the
        // same range. Letting UDP name the port and then demanding TCP match it
        // is a bet against that crowd, and under load it loses often enough to
        // fail a node's start outright.
        //
        // That reasoning is about a port being *taken*, though, and on Windows
        // the usual refusal is a port being *reserved* — the blocks Hyper-V,
        // WinNAT and WSL2 carve out of the ephemeral range, which are not the
        // same blocks for the two protocols. Against a reservation, retrying the
        // same way barely moves: Windows hands out ephemeral ports in ascending
        // order while a reserved block is contiguous and can be hundreds wide, so
        // each retry lands one port further into the same hole. A retry therefore
        // swaps the roles rather than repeating them — an ephemeral bind on the
        // refused side steps clear of that side's reservations in one move, since
        // the kernel never allocates out of them. Only worth doing when the port
        // is ours to choose, and never on the last attempt, so running out of
        // attempts still ends on the conservative order.
        const bool udp_names_port = listen_tcp && listen_udp && port == 0
                                    && attempt % 2 == 1 && attempt + 1 < kBindAttempts;
        // The port a socket was given when it asked for any.
        const auto port_of = [](const auto& socket) -> uint16_t {
            const auto address = socket.local_address();
            return address ? address->port : uint16_t{0};
        };
        if (udp_names_port) {
            // Failing on a port the kernel picked itself is not a failure another
            // port would fix, so there is nothing to walk to: leave the datagram
            // socket to the usual path below and let TCP name the port after all.
            if (auto opened = open_udp(0)) {
                udp  = *std::move(opened);
                port = port_of(udp);
            }
        }

        // Worth another attempt only for a port another one can stand in for. Every
        // other failure — no permission for a privileged port, a bind address that is
        // not on this host, IPv6 switched off — is the same on all 65535 of them, and
        // walking the range would only bury it under four more copies of itself.
        const auto retry = [&](const Error& error) {
            return is_port_unavailable(error) && attempt + 1 < kBindAttempts;
        };

        if (listen_tcp) {
            auto opened = open_tcp(port);
            if (!opened) {
                if (!retry(opened.error())) return std::move(opened).error();
                DEGITX_LOG_WARN(kLogNode, "TCP port {} is unavailable, trying another", port);
                continue;
            }
            tcp = *std::move(opened);
            if (port == 0) port = port_of(tcp);
        }

        // Skipped when the datagram socket already has the port: it named it.
        if (listen_udp && !udp.is_open()) {
            auto opened = open_udp(port);
            if (opened) {
                udp = *std::move(opened);
                if (port == 0) port = port_of(udp);
            } else if (retry(opened.error())) {
                DEGITX_LOG_WARN(kLogNode, "UDP port {} is unavailable, trying another", port);
                continue;
            } else if (listen_tcp) {
                // Out of attempts, or a failure no other port would fix: the node
                // still has a working transport, so it runs on that one rather
                // than refusing to start.
                DEGITX_LOG_WARN(kLogNode, "{}; this node runs TCP-only", opened.error().message());
            } else {
                return std::move(opened).error();
            }
        }

        if (config_.listen_port != 0 && port != config_.listen_port) {
            DEGITX_LOG_WARN(kLogNode, "Configured port {} was unavailable; listening on {} instead",
                            config_.listen_port, port);
        }

        listen_port_ = port;
        if (tcp.is_open()) {
            reactors_->first().listen(std::move(tcp));
            transports_ |= PeerTransportTcp;
        }
        if (udp.is_open()) {
            listen_on(std::move(udp));
            transports_ |= PeerTransportUdp;
        }
        return {};
    }

    // Reached only by running the port range off its end; the last attempt does
    // not retry, it settles for the transport it has.
    return Error{Errc::address_in_use,
                 std::format("no free port from {} upward on {}", config_.listen_port,
                             config_.bind_address.empty() ? "any address" : config_.bind_address)};
}

Status Node::Impl::start() {
    if (running_.exchange(true)) return Error{Errc::invalid_state, "the node is already running"};
    init_socket_library();

    // Takes down what did come up, the first `started` subsystems among it, in the
    // order stop() does.
    const auto fail = [this](Error error, size_t started) -> Status {
        stop_subsystems(started);
        running_.store(false);
        dialer_->stop();
        close_network();
        DEGITX_LOG_ERROR(kLogNode, "Node failed to start: {}", error.message());
        return error;
    };

    dialer_->start();  // a node may be restarted; clear any state from the last run

    if (Status opened = reactors_->open(); !opened) return fail(std::move(opened).error(), 0);
    if (Status running = runtime_.start(reactors_->first().loop()); !running)
        return fail(std::move(running).error(), 0);
    if (Status listening = open_listeners(); !listening)
        return fail(std::move(listening).error(), 0);
    if (reactors_->has_udp()) {
        reactors_->first().on_foreign_datagram(
            [this](ByteView datagram, const Address& from) { reflexive_.on_datagram(datagram, from); });
    }

    // Compute our advertised addresses once; the network monitor refreshes them
    // on change. Done here (not per-connection) so the send path stays syscall-free.
    rebuild_advertised_addresses(local_addresses());

    // Attach subsystems (registers their message handlers, event subscriptions
    // and service providers) BEFORE any reactor thread runs, so the router and the
    // event/service tables are fully built with no concurrent writes. Once per
    // subsystem for the node's life: what it registers is never cleared, so
    // attaching again on a restart would deliver every event to it twice.
    NodeContext ctx{node_, events_, services_, runtime_};
    for (; attached_ < subsystems_.size(); ++attached_) {
        const HandlerGate::Owner owner(subsystems_[attached_]->gate);
        subsystems_[attached_]->subsystem->attach(ctx);
    }
    for (const auto& attached : subsystems_) attached->gate.open();

    // Path sampling costs a timer and a look at every peer each interval, so it
    // runs only when asked for: by the config, or by someone listening (a
    // subsystem may have subscribed in attach() just above).
    uint32_t sample_ms = config_.path_sample_ms;
    if (sample_ms == 0 && !peer_path_.empty()) sample_ms = 100;
    reactors_->for_each([&](Reactor& r) { r.sample_paths(std::chrono::milliseconds(sample_ms)); });

    if (Status started = reactors_->start(&runtime_.pool()); !started)
        return fail(std::move(started).error(), 0);

    // A subsystem the application asked for that cannot run fails the start: a
    // node without the discovery or transfer it was configured with is not the
    // node that was asked for. The failing subsystem itself has left nothing running.
    for (size_t i = 0; i < subsystems_.size(); ++i) {
        if (Status started = subsystems_[i]->subsystem->start(); !started)
            return fail(std::move(started).error(), i);
    }

    start_network_monitor();

    DEGITX_LOG_INFO(kLogNode, "Node {} started on port {} ({}{}{}, {} reactor(s), {} subsystem(s))",
                    identity_.id.short_hex(), listen_port_,
                    ((transports_ & PeerTransportTcp) ? "tcp" : ""),
                    ((transports_ == (PeerTransportTcp | PeerTransportUdp)) ? "+" : ""),
                    ((transports_ & PeerTransportUdp) ? "udp" : ""), reactors_->size(),
                    subsystems_.size());
    return {};
}

void Node::Impl::stop() {
    if (!running_.exchange(false)) return;
    dialer_->stop();                        // no more fallback attempts get started
    stop_network_monitor();                 // no more NetworkChanged after this
    stop_subsystems(subsystems_.size());
    close_network();
    DEGITX_LOG_INFO(kLogNode, "Node {} stopped", identity_.id.short_hex());
}

void Node::Impl::stop_subsystems(size_t started) {
    // In reverse attach order, so a subsystem that depends on an earlier one (e.g.
    // Bittorrent borrowing DhtDiscovery's DhtClient) tears down before the
    // dependency it borrowed is itself stopped and destroyed.
    for (size_t i = subsystems_.size(); i-- > 0;) {
        // Waits for its handlers still running on the reactors, so that stop() has
        // the subsystem to itself.
        subsystems_[i]->gate.close();
        if (i < started) subsystems_[i]->subsystem->stop();
    }
}

void Node::Impl::close_network() {
    reactors_->stop();                      // close connections and sockets; join reactors
    runtime_.stop();
    {
        std::lock_guard lock(standby_mutex_);
        standbys_.clear();
    }
    transports_ = 0;
}

// ── Host network-change watch ────────────────────────────────────────────────
//
// One monitor, many reactors: the NetworkMonitor detects a change on its own
// thread and hands the new address set to the maintenance thread, which performs
// the (possibly slow) EventBus emit. Subscribers — PortMappingService, DhtDiscovery,
// … — react independently without the monitor knowing they exist.

void Node::Impl::start_network_monitor() {
    if (!config_.enable_network_monitor) return;

    maintenance_stop_ = false;
    maintenance_thread_ = std::thread([this] { maintenance_loop(); });

    monitor_ = std::make_unique<NetworkMonitor>();
    monitor_->start([this](const std::vector<IpAddress>& addresses) {
        // Runs on the monitor thread; just hand off and return promptly. Coalesces:
        // a burst collapses to one emit carrying the latest address set.
        {
            std::lock_guard<std::mutex> lock(maintenance_mutex_);
            pending_addresses_   = addresses;
            maintenance_pending_ = true;
        }
        maintenance_cv_.notify_one();
    });
}

void Node::Impl::stop_network_monitor() {
    monitor_.reset();  // joins the monitor thread → no further hand-offs

    {
        std::lock_guard<std::mutex> lock(maintenance_mutex_);
        maintenance_stop_ = true;
    }
    maintenance_cv_.notify_one();
    if (maintenance_thread_.joinable()) maintenance_thread_.join();
}

void Node::Impl::maintenance_loop() {
    for (;;) {
        std::vector<IpAddress> addresses;
        {
            std::unique_lock<std::mutex> lock(maintenance_mutex_);
            maintenance_cv_.wait(lock, [this] { return maintenance_pending_ || maintenance_stop_; });
            if (maintenance_stop_) return;
            maintenance_pending_ = false;
            addresses = std::move(pending_addresses_);
        }
        DEGITX_LOG_INFO(kLogNode, "Network change: {} local address(es); notifying subsystems",
                        addresses.size());
        rebuild_advertised_addresses(addresses);  // keep identify's advertised set fresh
        // Every external endpoint we learned was a mapping made by the path that
        // just changed underneath us. Holding on to it would aim a punch at a port
        // that no longer exists; peers re-report as their links come back.
        nat_status_.reset();
        // The network under our one datagram socket may be another one now. Every
        // datagram peer is told so by a packet from wherever that is, and proves
        // the move back (udp_connection.h, "Migration") — at once, rather than at
        // the next keep-alive.
        reactors_->first().nudge_datagram_peers();
        events_.emit(NetworkChanged{std::move(addresses)});
    }
}

// ── Connections ─────────────────────────────────────────────────────────────

void Node::Impl::connect(const std::string& host, uint16_t port) {
    // The dialer owns the transport choice: preferred first, the other raced in
    // after the fallback delay, loser dropped. See node/dialer.h.
    dialer_->dial(host, port);
}

Status Node::Impl::dial_direct(const Address& addr, TransportKind kind, const DialProfile& profile) {
    if (!is_dialable(addr)) return Error{Errc::invalid_argument, "not a dialable address"};
    if (kind == TransportKind::Udp && !reactors_->has_udp())
        return Error{Errc::unsupported, "this node has no datagram socket"};
    if (kind == TransportKind::Tcp && !config_.enable_tcp)
        return Error{Errc::unsupported, "TCP is disabled on this node"};
    // A relayed circuit is not dialed: it is negotiated with a third node and then
    // adopted (see node/circuit_service.h). There is no address to aim at here.
    if (kind == TransportKind::Relay)
        return Error{Errc::invalid_argument, "a relayed connection is not dialed"};

    // Straight to the reactor, deliberately around the Dialer: this dial is not a
    // race and must not become one (see node/dial_service.h). The Dialer is left
    // unaware of it, which is exactly right — its bookkeeping is keyed by
    // (reactor, conn) and simply does not match, so the connection's later
    // established/closed reports are no-ops there rather than corrections.
    const ConnId id = reactors_->pick(kind).connect(addr.ip.to_string(), addr.port, kind, profile);
    if (id == kInvalidConnId) return Error{Errc::unsupported, "this node has no datagram socket"};
    return {};
}

// ── CircuitService: a relayed byte stream becomes a peer connection ─────────

Result<PeerRoute> Node::Impl::adopt_circuit(const PeerId& carrier, std::unique_ptr<Link> link,
                                      ConnRole role, bool connected) {
    if (!link) return Error{Errc::invalid_argument, "no link to adopt"};

    // The carrier has to still be a peer: it is the only thing this circuit's bytes
    // can travel through, and a connection whose carrier is already gone would
    // simply sit there until the establish deadline reaped it.
    const auto carrier_route = peers_.route(carrier);
    if (!carrier_route) return Error{Errc::not_connected, "the carrier is no longer a peer"};

    // Inbound circuits go through the same admission gate as an accepted socket.
    // A relayed connection is cheaper for whoever opens it than a direct one — no
    // NAT to get through, someone else's bandwidth — so if anything it deserves the
    // gate more, not less.
    if (role == ConnRole::Inbound && !admit_inbound())
        return Error{Errc::limit_exceeded, "this node is at its peer limit"};

    Reactor& reactor = reactors_->by_index(carrier_route->reactor);
    // Same reactor as the carrier, which is the whole point: every byte of this
    // circuit arrives on the carrier's connection and leaves through it, so the two
    // share a thread and the relayed path needs no locks and no hand-offs.
    const ConnId id = reactor.reserve_conn_id();
    reactor.adopt_link(id, std::move(link), role, connected);
    return PeerRoute{carrier_route->reactor, id};
}

void Node::Impl::wake_circuit(PeerRoute route, IoEvents events) {
    reactors_->by_index(route.reactor).wake(route.conn, events);
}

void Node::Impl::close_circuit(PeerRoute route, CloseReason reason) {
    reactors_->by_index(route.reactor).close(route.conn, reason);
}

// A circuit whose relay forwards datagrams lives entirely on the mux's reactor:
// the carriers are datagram connections, and so is the connection the circuit is.

std::optional<PeerRoute> Node::Impl::datagram_route(const PeerId& id) const {
    const auto info = peers_.info(id);
    if (!info || info->transport != TransportKind::Udp) return std::nullopt;
    return peers_.route(id);
}

Result<PeerRoute> Node::Impl::dial_relayed(const PeerId& carrier, uint64_t cid,
                                     ForwardedCircuit circuit) {
    const auto route = datagram_route(carrier);
    if (!route) return Error{Errc::not_connected, "the carrier is not a datagram peer"};
    Reactor& reactor = reactors_->by_index(route->reactor);
    const ConnId id = reactor.reserve_conn_id();
    reactor.connect_relayed(id, route->conn, cid, std::move(circuit));
    return PeerRoute{route->reactor, id};
}

Result<PeerRoute> Node::Impl::expect_relayed(const PeerId& carrier, uint64_t cid,
                                       ForwardedCircuit circuit) {
    const auto route = datagram_route(carrier);
    if (!route) return Error{Errc::not_connected, "the carrier is not a datagram peer"};
    // The same gate adopt_circuit applies, for the same reason.
    if (!admit_inbound()) return Error{Errc::limit_exceeded, "this node is at its peer limit"};
    Reactor& reactor = reactors_->by_index(route->reactor);
    const ConnId id = reactor.reserve_conn_id();
    reactor.expect_relayed(id, route->conn, cid, std::move(circuit));
    return PeerRoute{route->reactor, id};
}

Status Node::Impl::forward_datagrams(const PeerId& dialer, const PeerId& responder, uint64_t cid,
                               std::shared_ptr<std::atomic<uint64_t>> bytes, uint64_t rate,
                               uint64_t burst) {
    const auto from = datagram_route(dialer);
    const auto to   = datagram_route(responder);
    if (!from || !to || from->reactor != to->reactor)
        return Error{Errc::unsupported, "the two ends are not datagram peers on one socket"};
    reactors_->by_index(from->reactor).forward_datagrams(from->conn, to->conn, cid, std::move(bytes),
                                                         rate, burst);
    return {};
}

void Node::Impl::stop_forwarding(uint64_t cid) {
    reactors_->first().stop_forwarding(cid);
}

void Node::Impl::report_dial_failed(const std::string& host, uint16_t port) {
    // Only a numeric target can be handed on as an Address; a dial by hostname has
    // no dialable Address to report (peers cannot use our resolver), and the
    // subscribers of this event — a reconnection policy, say — deal in addresses.
    const auto ip = IpAddress::parse(host);
    if (!ip) return;
    const Address addr{*ip, port};
    dial_failed_.call(addr);
}

std::optional<Peer> Node::Impl::peer(const PeerId& id) {
    auto route = peers_.route(id);
    if (!route) return std::nullopt;
    return make_peer(id, *route);
}

// ── Application messaging ────────────────────────────────────────────────────

namespace {

/// When a message sent now with `options` stops being worth sending; none for a
/// reliable one. Taken at the call, so the time it spends reaching its reactor
/// counts against it like any other wait.
Deadline deadline_of(const SendOptions& options) {
    if (!options.live()) return Deadline{};
    return std::chrono::steady_clock::now() + (std::min)(options.lifetime, SendOptions::kMaxLifetime);
}

/// The tag a message sent with `options` reports its outcome under; none for a
/// reliable one.
uint64_t tag_of(const SendOptions& options) { return options.live() ? options.tag : 0; }

/// The rank a live message sent with `options` is scheduled in.
uint8_t rank_of(const SendOptions& options) {
    return (std::min)(options.rank, static_cast<uint8_t>(SendOptions::kLiveRanks - 1));
}

} // namespace

bool Node::Impl::send_to(const PeerId& to, FrameHeader header, ByteView payload, SendOptions options) {
    // Route and writability in one lookup. The answer is the queue's state as of
    // now rather than after this message lands — the send itself is handed to the
    // owning reactor and completes there — which is all a backpressure hint can
    // ever be, and is enough: it is the *previous* messages that filled the queue.
    auto dest = peers_.destination(to);
    if (!dest) return false;
    // Charged before the hand-off and discharged by the reactor task, so a caller
    // in a tight loop is answered on what it has actually offered rather than on
    // what the reactor has managed to look at so far.
    dest->in_transit->bytes += payload.size();
    const bool room = has_room(to, *dest);
    route_send(to, *dest, header, payload.to_bytes(), options);
    return room;
}

bool Node::Impl::broadcast_all(FrameHeader header, ByteView payload, SendOptions options) {
    // To each peer once, over its live route. Not to every connection a reactor
    // holds: a peer's second link — a standby (hold_standby), or the loser of a
    // race not torn down yet — is Established too, and a frame sent on it as well
    // arrives twice.
    std::vector<std::vector<ConnId>> to(reactors_->size());
    for (const PeerRoute& route : peers_.routes()) to[route.reactor].push_back(route.conn);

    auto data = std::make_shared<const Bytes>(payload.to_bytes());
    const Deadline deadline = deadline_of(options);
    const uint64_t tag = tag_of(options);
    const uint8_t rank = rank_of(options);
    for (size_t i = 0; i < to.size(); ++i) {
        if (to[i].empty()) continue;
        reactors_->by_index(static_cast<uint8_t>(i))
            .broadcast(header, data, std::move(to[i]), deadline, tag, rank);
    }
    return peers_.all_writable();
}

bool Node::Impl::peer_writable(const PeerId& id) const {
    const auto dest = peers_.destination(id);
    return dest && has_room(id, *dest);
}

bool Node::Impl::has_room(const PeerId& to, const PeerTable::Destination& dest) const {
    // Both halves of the backlog: what the reactor has already queued (`writable`)
    // *and* what a caller has handed over that the reactor has not taken up yet.
    // Reporting only the first would answer "there is room" to a caller that has
    // just filled the queue itself.
    const auto room = [this](const PeerTable::Destination& d) {
        return d.writable && d.in_transit->bytes <= send_low_water();
    };
    if (room(dest)) return true;
    // Asked again once it is known that somebody waits: what made it "no" may have
    // gone in between, with nobody to tell.
    dest.in_transit->refused = true;
    const auto now = peers_.destination(to);
    return now && room(*now);
}

void Node::Impl::report_opening(const PeerId& id) {
    const auto dest = peers_.destination(id);
    if (!dest || !dest->writable || dest->in_transit->bytes > send_low_water()) return;
    if (!dest->in_transit->refused.exchange(false)) return;
    // Posted, never called from here: this may be inside the very send() that was
    // answered "no", on a thread holding locks of its caller's.
    reactors_->by_index(dest->route.reactor).post([this, id] {
        if (const auto route = peers_.route(id)) peer_writable_.call(make_peer(id, *route));
    });
}

// ── Routed send/close (used by Node and Peer) ───────────────────────────────

void Node::Impl::route_send(const PeerId& to, const PeerTable::Destination& dest, FrameHeader header,
                            Bytes payload, SendOptions options) {
    Reactor& reactor = reactors_->by_index(dest.route.reactor);
    reactor.execute([this, &reactor, conn = dest.route.conn, to, header, payload = std::move(payload),
                     deadline = deadline_of(options), tag = tag_of(options), rank = rank_of(options),
                     in_transit = dest.in_transit] {
        // Discharged whether or not the connection is still there, and *before*
        // the frame is queued rather than after: from here on these bytes are
        // counted by the send queue instead, and the connection weighs both
        // together (Connection::backlog). Discharging afterwards would leave a
        // window where they were counted twice — and, worse, one where they were
        // counted by neither, which is what an opening must never be reported on.
        in_transit->bytes -= payload.size();
        if (auto* c = reactor.find(conn)) c->send(header, ByteView(payload), deadline, tag, rank);
        if (in_transit->refused && in_transit->bytes <= send_low_water()) report_opening(to);
    });
}

void Node::Impl::set_send_ceiling(const PeerId& id, uint64_t bits_per_second) {
    {
        std::lock_guard lock(ceilings_mutex_);
        if (bits_per_second == 0) {
            ceilings_.erase(id);
        } else {
            ceilings_[id] = bits_per_second;
        }
    }
    const auto dest = peers_.destination(id);
    if (!dest) return;
    // Posted, never run inline: the caller may be a handler on that very
    // reactor, holding locks of its own.
    Reactor& reactor = reactors_->by_index(dest->route.reactor);
    const ConnId conn = dest->route.conn;
    reactor.post([&reactor, conn, bits_per_second] {
        if (auto* c = reactor.find(conn)) c->set_send_ceiling(bits_per_second);
    });
}

size_t Node::Impl::send_low_water() const noexcept {
    const size_t limit = config_.send_queue_limit != 0 ? config_.send_queue_limit
                                                       : Connection::kDefaultSendHighWater;
    return limit / 4;
}

void Node::Impl::route_close(PeerRoute route) {
    reactors_->by_index(route.reactor).close(route.conn, CloseReason::LocalClose);
}

void Node::Impl::close_duplicate(PeerRoute route) {
    reactors_->by_index(route.reactor).close(route.conn, CloseReason::DuplicateConn);
}

// ── ConnectionDelegate (reactor thread) ─────────────────────────────────────

bool Node::Impl::admit_inbound() {
    // Coarse gate at accept time: refuse new inbound when at capacity, before any
    // handshake cost. The exact per-peer cap (which can tell a reconnect of a
    // known peer from a brand-new one) is enforced in on_established below.
    const size_t cap = max_peers_.load(std::memory_order_relaxed);
    return cap == 0 || peers_.size() < cap;
}

void Node::Impl::on_established(Connection& conn) {
    if (config_.send_queue_limit != 0) conn.set_send_high_water(config_.send_queue_limit);

    // Settle the dial race first: this attempt won its target, so any sibling
    // attempt over the other transport is redundant and gets cancelled — unless it
    // has established too, in which case it arrives here as an ordinary duplicate
    // and the peer table decides between them (see dialer.h). Done before
    // the checks below so a self-connection or a rejected duplicate still counts
    // as "this dial resolved" rather than leaving the race running.
    if (conn.role() == ConnRole::Outbound)
        dialer_->on_established(PeerRoute{conn.reactor_index(), conn.id()});

    // Reject self-connections: a self-certifying handshake against our own
    // listener yields our own id. (Common once DHT/discovery starts dialing.)
    if (conn.remote_id() == identity_.id) {
        reactors_->by_index(conn.reactor_index()).close(conn.id(), CloseReason::LocalClose);
        return;
    }

    // Peer-limit backstop. Inbound handshakes that raced past admit_inbound()
    // before the cap was hit are rejected here, now that we know the remote id.
    // A reconnect/duplicate of an already-known peer does not grow the count, so
    // it is allowed through (the peer-table tie-break supersedes the old link).
    // Our own outbound dials are intentional and never rejected.
    const size_t cap = max_peers_.load(std::memory_order_relaxed);
    if (cap != 0 && conn.role() == ConnRole::Inbound &&
        peers_.size() >= cap && !peers_.contains(conn.remote_id())) {
        DEGITX_LOG_DEBUG(kLogNode, "Rejecting inbound peer {}; peer limit ({}) reached",
                         conn.remote_id().short_hex(), cap);
        reactors_->by_index(conn.reactor_index()).close(conn.id(), CloseReason::PeerLimit);
        return;
    }

    PeerInfo info;
    info.id        = conn.remote_id();
    info.direction = conn.role();
    info.transport = conn.transport();
    info.endpoint  = conn.remote_endpoint();
    // Outbound: remember the address we dialed — but only if it was a numeric IP.
    // A dial-by-hostname target isn't a dialable Address (peers can't use our name),
    // and the resolved IP is re-learned via identify anyway.
    if (conn.has_dial_address())
        if (auto ip = IpAddress::parse(conn.dial_host()))
            info.addresses.push_back(Address{*ip, conn.dial_port()});

    const PeerRoute route{conn.reactor_index(), conn.id()};
    // Symmetric tie-break for a simultaneous cross-connect: both peers keep the
    // link initiated by the smaller id, so they converge on the same connection.
    const bool prefer_outbound = identity_.id < conn.remote_id();
    const auto outcome = peers_.add(info, route, prefer_outbound);

    // Turned down: the link it lost to stays the peer's, and this one is held a
    // while — the peer's standby — in case that link has gone dead. Both ends
    // turn down the same one, so both hold it. Nothing is sent on it until then.
    if (outcome.result == PeerTable::AddResult::Rejected) {
        hold_standby(info, route);
        return;
    }
    // Tear down a link this one replaced so it can't linger holding an fd. Its
    // on_closed is a no-op: the peer table no longer maps its route, so it
    // neither evicts the survivor nor fires a spurious disconnect.
    if (outcome.close) close_duplicate(*outcome.close);

    take_up(conn);

    // Tell the peer how to reach us, and what address we see it at, on the
    // surviving link — including the winner of a cross-connect race.
    //
    // Queued before any handler below can queue anything, so it is the first
    // message on the connection. Its lane (Control) would put it ahead of what is
    // still waiting anyway, but a handler sending enough to be written at once
    // would otherwise beat it to the wire.
    send_identify(conn);

    // Fire "connected" only on the 0→1 transition. A reconnect/duplicate that
    // merely swapped the live route keeps the peer connected from the app's view —
    // but what was sent on the route it replaced may not have arrived, so those who
    // said something on "connected" hear that they may have to say it again.
    if (outcome.result == PeerTable::AddResult::NewPeer) {
        DEGITX_LOG_INFO(kLogNode, "Peer {} connected ({} over {})", conn.remote_id().short_hex(),
                        (conn.role() == ConnRole::Inbound ? "inbound" : "outbound"),
                        to_string(conn.transport()));
        peer_connected_.call(make_peer(conn.remote_id(), route));
    } else if (outcome.result == PeerTable::AddResult::Replaced) {
        DEGITX_LOG_INFO(kLogNode, "Peer {} moved to another link (over {})",
                        conn.remote_id().short_hex(), to_string(conn.transport()));
        peer_rerouted_.call(make_peer(conn.remote_id(), route));
        report_opening(conn.remote_id());
    }
}

void Node::Impl::take_up(Connection& conn) {
    // Hand the peer's in-transit counter to the connection that now carries its
    // traffic, so the send queue's marks weigh what callers have offered as well
    // as what is already queued — the two halves of one backlog, and the reason a
    // caller told "no room" is always the one told when the room comes back. The
    // route check keeps the loser of a race off the survivor's counter.
    const auto dest = peers_.destination(conn.remote_id());
    if (!dest || dest->route != PeerRoute{conn.reactor_index(), conn.id()}) return;
    conn.set_in_transit({dest->in_transit, &dest->in_transit->bytes});
    // And the ceiling its sends were given, which goes with the peer.
    uint64_t ceiling = 0;
    {
        std::lock_guard lock(ceilings_mutex_);
        if (const auto it = ceilings_.find(conn.remote_id()); it != ceilings_.end())
            ceiling = it->second;
    }
    if (ceiling != 0) conn.set_send_ceiling(ceiling);
}

// ── Standby ─────────────────────────────────────────────────────────────────
//
// Two connections to one peer: the peer table keeps one by rules both ends read
// alike, and the other used to be closed at once. But the one kept may be a link
// gone dead — the peer moved (a VPN switched on, another network) and neither
// end hears the other on it, while a new one, dialed to where the peer is now,
// comes up beside it — and closed, the new one would leave the peer with nothing
// that works until the dead one timed out. So the one turned down is held a
// while instead; the one kept going unanswered for kDeadAfter, or closing as
// links that die do, hands over to it — both ends notice, each by its own
// link — and past kStandbyFor it is closed after all.

void Node::Impl::hold_standby(const PeerInfo& info, PeerRoute route) {
    // One standby a peer: of two, the one the peer table's rules prefer — as at
    // the other end, which holds the same two.
    const bool prefer_outbound = identity_.id < info.id;
    std::optional<PeerRoute> dropped;
    uint64_t watch = 0;
    {
        std::lock_guard lock(standby_mutex_);
        auto [it, fresh] = standbys_.try_emplace(info.id);
        if (!fresh && !PeerTable::prevails(info, it->second.info, prefer_outbound)) {
            dropped = route;
        } else {
            if (!fresh) dropped = it->second.route;
            watch = ++standby_watches_;
            it->second = Standby{info, route, std::chrono::steady_clock::now() + kStandbyFor, watch};
        }
    }
    if (dropped) close_duplicate(*dropped);
    if (watch == 0) return;  // the one held is watched already
    DEGITX_LOG_DEBUG(kLogNode, "Peer {}: another link, held as a standby", info.id.short_hex());
    watch_standby(info.id, watch);
}

size_t Node::Impl::standbys() const {
    std::lock_guard lock(standby_mutex_);
    return standbys_.size();
}

void Node::Impl::watch_standby(const PeerId& id, uint64_t watch) {
    const auto live = peers_.route(id);
    if (!live) return;  // gone: on_closed dealt with its standby
    Reactor& reactor = reactors_->by_index(live->reactor);
    reactor.execute([this, id, watch, &reactor, index = live->reactor] {
        reactor.schedule(kStandbyCheck, [this, id, watch, index] { check_standby(id, index, watch); });
    });
}

void Node::Impl::check_standby(const PeerId& id, uint8_t reactor, uint64_t watch) {
    if (!running_.load()) return;
    const auto now = std::chrono::steady_clock::now();
    std::optional<PeerRoute> expired;
    {
        std::lock_guard lock(standby_mutex_);
        const auto it = standbys_.find(id);
        if (it == standbys_.end() || it->second.watch != watch) return;  // another watches
        if (now >= it->second.until) {
            expired = it->second.route;
            standbys_.erase(it);
        }
    }
    if (expired) {
        close_duplicate(*expired);
        return;
    }
    const auto live = peers_.route(id);
    if (!live) return;
    if (live->reactor != reactor) {  // the peer's link changed meanwhile
        watch_standby(id, watch);
        return;
    }
    if (Connection* conn = reactors_->by_index(reactor).find(live->conn)) {
        if (!conn->path_now().answers(now)) {
            DEGITX_LOG_INFO(kLogNode, "Peer {}: its link went unanswered; the standby takes over",
                            id.short_hex());
            if (take_over(id, *live, /*close_from=*/true)) return;
        }
    }
    reactors_->by_index(reactor).schedule(
        kStandbyCheck, [this, id, reactor, watch] { check_standby(id, reactor, watch); });
}

bool Node::Impl::take_over(const PeerId& id, PeerRoute from, bool close_from) {
    Standby standby;
    {
        std::lock_guard lock(standby_mutex_);
        const auto it = standbys_.find(id);
        if (it == standbys_.end()) return false;
        standby = std::move(it->second);
        standbys_.erase(it);
    }
    if (!peers_.supersede(standby.info, from, standby.route)) {
        close_duplicate(standby.route);  // the live link is another by now
        return false;
    }
    if (close_from) close_duplicate(from);
    // As a link that replaced another in on_established: the peer's own, then
    // identify, then those who said something on the link that went.
    Reactor& reactor = reactors_->by_index(standby.route.reactor);
    reactor.execute([this, id, route = standby.route, &reactor] {
        Connection* conn = reactor.find(route.conn);
        if (!conn) return;  // closed meanwhile: its on_closed settles the table
        take_up(*conn);
        send_identify(*conn);
        peer_rerouted_.call(make_peer(id, route));
        report_opening(id);
    });
    return true;
}

void Node::Impl::on_frame(Connection& conn, const Frame& frame) {
    // Control is the node's own plane (identify); it never reaches the app router.
    if (frame.header.type == MessageType::Control) {
        handle_identify(conn, frame);
        return;
    }
    Peer peer = make_peer(conn.remote_id(), PeerRoute{conn.reactor_index(), conn.id()});
    if (!router_.dispatch(peer, frame)) {
        DEGITX_LOG_DEBUG(kLogNode, "No handler for frame from {} (type {}, channel {})",
                         conn.remote_id().short_hex(),
                         static_cast<int>(frame.header.type), frame.header.channel);
    }
}

void Node::Impl::on_closed(Connection& conn, CloseReason reason) {
    // Tell the dial race this attempt is out. If it was the last one and none
    // succeeded, the dialer reports the target as failed — a redial policy
    // (ReconnectionService) needs to know its in-flight dial resolved, or it would
    // wait out a timeout before retrying. The dialer coalesces that into exactly
    // one report per target, however many transports were raced.
    if (conn.role() == ConnRole::Outbound)
        dialer_->on_closed(PeerRoute{conn.reactor_index(), conn.id()});

    // Only peers that actually established were registered.
    if (conn.remote_id().is_zero()) return;

    const PeerId    id = conn.remote_id();
    const PeerRoute route{conn.reactor_index(), conn.id()};

    // A standby closing is forgotten. The live link dying with one held hands
    // over to it: the peer is still there, on the other link.
    {
        std::lock_guard lock(standby_mutex_);
        const auto it = standbys_.find(id);
        if (it != standbys_.end() && it->second.route == route) {
            standbys_.erase(it);
            return;
        }
    }
    const bool died = reason == CloseReason::IdleTimeout || reason == CloseReason::PeerReset;
    if (died && take_over(id, route, /*close_from=*/false)) return;

    // Disconnect fires only for the connection currently registered for this peer.
    // A loser of a duplicate race (or a rejected self-connection) is not mapped
    // under its route, so removing it is a no-op and must NOT surface a disconnect
    // for a peer that is still connected over the surviving link.
    if (!peers_.remove(id, route)) return;
    // The peer is gone, and its standby with it.
    std::optional<PeerRoute> standby;
    {
        std::lock_guard lock(standby_mutex_);
        if (const auto it = standbys_.find(id); it != standbys_.end()) {
            standby = it->second.route;
            standbys_.erase(it);
        }
    }
    if (standby) close_duplicate(*standby);
    // What this peer told us about our external endpoint went with it: the mapping
    // it observed may well have been made for its link alone, and keeping it would
    // let a long-gone peer keep voting on how our NAT behaves.
    nat_status_.forget(id);
    {
        std::lock_guard lock(ceilings_mutex_);
        ceilings_.erase(id);
    }
    DEGITX_LOG_INFO(kLogNode, "Peer {} disconnected ({})", id.short_hex(), to_string(reason));
    peer_disconnected_.call(id, reason);
}

void Node::Impl::on_writable_changed(Connection& conn, bool writable) {
    // Only an established peer has a table entry to record this against; a
    // connection still handshaking cannot be sent to anyway.
    if (conn.remote_id().is_zero()) return;
    const PeerRoute route{conn.reactor_index(), conn.id()};
    peers_.set_writable(conn.remote_id(), route, writable);

    // Only the opening is worth waking anyone for. "You have filled up" is
    // already answered by send() returning false at the moment it happens, so an
    // event for it would tell the caller what it has just been told.
    if (!writable) return;
    peer_writable_.call(make_peer(conn.remote_id(), route));
}

void Node::Impl::on_path_sample(Connection& conn, const PathStats& stats) {
    if (conn.remote_id().is_zero()) return;
    const PeerRoute route{conn.reactor_index(), conn.id()};
    // A connection that lost the duplicate race is still sampled until it is
    // gone; only the peer's live route speaks for the peer.
    if (!peers_.set_path(conn.remote_id(), route, stats) || peer_path_.empty()) return;
    peer_path_.call(make_peer(conn.remote_id(), route), stats);
}

void Node::Impl::on_live_outcome(Connection& conn, const LiveOutcome& outcome) {
    if (conn.remote_id().is_zero()) return;
    // Whichever of a peer's links the message went on: it was sent to the peer.
    live_outcome_.call(make_peer(conn.remote_id(), PeerRoute{conn.reactor_index(), conn.id()}),
                       outcome);
}

void Node::Impl::on_moved(Connection& conn) {
    // One end's address changed under the connection, so what each side told the
    // other it sees is stale: the peer's own endpoint (its NatStatus, what a punch
    // aims at) and our view of where it can be dialled. Identify again — both
    // ends hear of the move, so both answer it.
    DEGITX_LOG_DEBUG(kLogNode, "Path to peer {} changed; identifying again",
                     conn.remote_id().short_hex());
    const PeerRoute route{conn.reactor_index(), conn.id()};
    peers_.set_endpoint(conn.remote_id(), route, conn.remote_endpoint());
    send_identify(conn);
    // Only the peer's live link speaks for it: a duplicate on its way out moving
    // tells nobody anything.
    if (peers_.route(conn.remote_id()) != route) return;
    peer_moved_.call(make_peer(conn.remote_id(), route));
}

void Node::Impl::on_dial_aborted(uint8_t reactor_index, ConnId id,
                           const std::string& /*host*/, uint16_t /*port*/) {
    // The attempt died before there was ever a Connection (unresolvable host, no
    // socket). It resolves exactly like a connection that closed without
    // establishing, so the dialer can move on to the next transport at once.
    dialer_->on_closed(PeerRoute{reactor_index, id});
}

// ── Identify: dialable-address discovery (reactor thread) ────────────────────
//
// A TCP socket only exposes a peer's ephemeral source port, so an inbound peer's
// dialable address is unknowable from the connection alone. Right after the
// handshake each side sends a Control/identify frame; the receiver pairs the
// peer's advertised listen port with the IP it sees to recover the dialable
// address, and learns its own public address from the peer's observation.

void Node::Impl::send_identify(Connection& conn) {
    IdentifyMessage msg;
    msg.listen_port = listen_port_;
    msg.addresses   = advertised_addresses();
    // Both transports share listen_port_, so which of them a peer may dial there
    // is a property of the node, not of the address — say it once, here.
    msg.transports  = transports_;
    const IpAddress seen_ip = conn.remote_ip();
    if (!seen_ip.is_unspecified()) {
        // The port we saw the peer at is worth reporting on exactly one of the two
        // wires. On TCP it is an ephemeral port its OS picked for this one outbound
        // socket and tells the peer nothing it can use. On a datagram link every
        // peer shares ONE socket, so that port is what the peer's NAT mapped that
        // socket to — the port a third party has to aim at to reach it, and the
        // only thing a hole punch can be pointed at. So: report it there, and only
        // there. A zero port keeps the old meaning ("IP only"), which is what an
        // older peer already expects and what TCP still sends.
        uint16_t seen_port = 0;
        if (conn.transport() == TransportKind::Udp)
            if (const auto endpoint = conn.remote_endpoint()) seen_port = endpoint->port;
        msg.observed = Address{seen_ip, seen_port};
    }

    const Bytes payload = msg.encode();
    conn.send(FrameHeader{MessageType::Control, 0, 0}, ByteView(payload));
}

void Node::Impl::handle_identify(Connection& conn, const Frame& frame) {
    const auto msg = IdentifyMessage::decode(frame.payload);
    if (!msg) {
        DEGITX_LOG_DEBUG(kLogNode, "Ignoring malformed identify from {}",
                         conn.remote_id().short_hex());
        return;
    }

    // The peer's dialable addresses: the address we see it at paired with its
    // advertised listen port (the linchpin for inbound peers), plus any extra
    // addresses it self-advertised. PeerTable de-duplicates and caps the set.
    const PeerRoute identify_route{conn.reactor_index(), conn.id()};
    const IpAddress seen_ip = conn.remote_ip();
    if (msg->transports != 0) {
        peers_.set_supported_transports(conn.remote_id(), identify_route, msg->transports);
        // ...and tell the dialer, which is the half that actually saves anything:
        // without it every later dial to this address pays the fallback delay again
        // to rediscover what we are being told right here. Only addresses this node
        // can vouch for are recorded — the one we dialed ourselves, and the IP we
        // observe the peer at paired with the listen port it claims. The addresses
        // in msg->addresses are the peer's unverified word about where *anyone*
        // lives, so letting them carry a transports mask would let one peer set the
        // dial order for somebody else's address.
        if (conn.has_dial_address())
            dialer_->remember(conn.dial_host(), conn.dial_port(), msg->transports);
        if (msg->listen_port != 0 && !seen_ip.is_unspecified())
            dialer_->remember(seen_ip.to_string(), msg->listen_port, msg->transports);
    }

    std::vector<Address> candidates;
    if (msg->listen_port != 0 && !seen_ip.is_unspecified())
        candidates.push_back(Address{seen_ip, msg->listen_port});
    for (const Address& a : msg->addresses)
        if (is_dialable(a))
            candidates.push_back(a);

    if (!candidates.empty()) {
        const auto added = peers_.add_addresses(conn.remote_id(), identify_route, candidates);
        if (!added.empty())
            DEGITX_LOG_DEBUG(kLogNode, "Learned {} address(es) for peer {} (e.g. {})",
                             added.size(), conn.remote_id().short_hex(),
                             added.front().to_string());
    }

    // Learn our own public address: pair the IP the peer saw us at with OUR listen
    // port, since on TCP its observed port is our ephemeral source port and is not
    // dialable.
    if (msg->observed && !msg->observed->ip.is_unspecified()) {
        if (listen_port_ != 0)
            record_observed_address(Address{msg->observed->ip, listen_port_});

        // A datagram peer reports the port as well, and there it is not ephemeral:
        // it is what a NAT mapped our one shared socket to. That endpoint — not the
        // listen port, which a NAT is under no obligation to preserve — is what a
        // third peer would have to aim at, so it is kept apart from the address set
        // above and classified across peers (see node/nat_status.h).
        if (conn.transport() == TransportKind::Udp && msg->observed->port != 0)
            nat_status_.record_udp_observation(conn.remote_id(), *msg->observed,
                                               is_own_endpoint(*msg->observed));
    }
}

bool Node::Impl::is_own_endpoint(const Address& addr) const {
    std::lock_guard<std::mutex> lock(advertised_mutex_);
    // The advertised set is every local interface IP paired with our listen port —
    // so a match means the peer reached us without anything rewriting the endpoint
    // on the way, i.e. there is no NAT between us.
    return std::find(advertised_addresses_.begin(), advertised_addresses_.end(), addr) !=
           advertised_addresses_.end();
}

std::vector<Address> Node::Impl::advertised_addresses() const {
    std::lock_guard<std::mutex> lock(advertised_mutex_);
    return advertised_addresses_;  // hot path: just hand back the stored snapshot
}

void Node::Impl::rebuild_advertised_addresses(const std::vector<IpAddress>& local_ips) {
    // Pair each local interface IP with our listen port. A non-listening node has
    // nothing dialable to advertise. Called off the hot path: once at start() and
    // again whenever the NetworkMonitor reports the interface set changed.
    std::vector<Address> fresh;
    if (listen_port_ != 0) {
        for (const IpAddress& ip : local_ips) {
            if (ip.is_unspecified()) continue;
            // As peers read them, and tell us them (is_own_endpoint).
            fresh.push_back(Address{without_zone(ip), listen_port_});
            if (fresh.size() >= IdentifyMessage::kMaxAddresses) break;
        }
    }
    std::lock_guard<std::mutex> lock(advertised_mutex_);
    advertised_addresses_ = std::move(fresh);
}

void Node::Impl::record_observed_address(const Address& addr) {
    std::lock_guard<std::mutex> lock(observed_mutex_);
    if (std::find(observed_addresses_.begin(), observed_addresses_.end(), addr) != observed_addresses_.end())
        return;
    if (observed_addresses_.size() >= 16) return;  // bound (NAT remap churn / hostile peers)
    observed_addresses_.push_back(addr);
    DEGITX_LOG_DEBUG(kLogNode, "Observed own address {} (reported by a peer)", addr.to_string());
}

std::vector<Address> Node::Impl::observed_addresses() const {
    std::lock_guard<std::mutex> lock(observed_mutex_);
    return observed_addresses_;
}

// ── The facade ──────────────────────────────────────────────────────────────

Node::Node(NodeConfig config) : impl_(std::make_unique<Impl>(*this, std::move(config))) {}

Node::~Node() {
    impl_->stop();
    // A subsystem may still use the node as it is destroyed, and the node reaches
    // everything through impl_, which a unique_ptr may clear before it deletes what it
    // held (libc++ does). So they go first, while it is all there.
    impl_->subsystems_.clear();
}

void Node::own_subsystem(std::unique_ptr<Subsystem> subsystem) {
    impl_->subsystems_.push_back(std::make_unique<Impl::Attached>());
    impl_->subsystems_.back()->subsystem = std::move(subsystem);
}

Subsystem* Node::find_subsystem(bool (*matches)(Subsystem&)) const noexcept {
    for (const auto& attached : impl_->subsystems_)
        if (matches(*attached->subsystem)) return attached->subsystem.get();
    return nullptr;
}

MessageJson* Node::json() noexcept { return subsystem<MessageJson>(); }

Status Node::start() { return impl_->start(); }
void   Node::stop() { impl_->stop(); }

const PeerId&      Node::local_id() const noexcept { return impl_->identity_.id; }
uint16_t           Node::listen_port() const noexcept { return impl_->listen_port_; }
uint8_t            Node::transports() const noexcept { return impl_->transports_; }
const std::string& Node::protocol() const noexcept { return impl_->config_.protocol; }
EventBus&          Node::events() noexcept { return impl_->events_; }
ServiceRegistry&   Node::services() noexcept { return impl_->services_; }
const NatStatus&   Node::nat_status() const noexcept { return impl_->nat_status_; }

void Node::connect(const Address& address) { connect(address.ip.to_string(), address.port); }
void Node::connect(const std::string& host, uint16_t port) { impl_->connect(host, port); }

size_t                   Node::peer_count() const noexcept { return impl_->peers_.size(); }
size_t                   Node::standbys() const { return impl_->standbys(); }
std::vector<PeerInfo>    Node::peers() const { return impl_->peers_.snapshot(); }
std::optional<Peer>      Node::peer(const PeerId& id) { return impl_->peer(id); }
std::vector<Address>     Node::observed_addresses() const { return impl_->observed_addresses(); }
std::optional<PathStats> Node::path_stats(const PeerId& id) const { return impl_->peers_.path(id); }

std::vector<PeerId> Node::connected_peers() const {
    std::vector<PeerId> ids;
    for (const auto& info : impl_->peers_.snapshot()) ids.push_back(info.id);
    return ids;
}

size_t Node::max_peers() const noexcept { return impl_->max_peers_.load(std::memory_order_relaxed); }
void   Node::set_max_peers(size_t n) noexcept { impl_->max_peers_.store(n, std::memory_order_relaxed); }
bool   Node::peer_limit_reached() const noexcept {
    const size_t cap = max_peers();
    return cap != 0 && peer_count() >= cap;
}

bool Node::send(const PeerId& to, std::string_view channel, ByteView payload, SendOptions options) {
    const FrameHeader header{MessageType::App, 0, MessageRouter::channel_id(channel)};
    return impl_->send_to(to, header, payload, options);
}

bool Node::broadcast(std::string_view channel, ByteView payload, SendOptions options) {
    const FrameHeader header{MessageType::App, 0, MessageRouter::channel_id(channel)};
    return impl_->broadcast_all(header, payload, options);
}

bool Node::send(const PeerId& to, MessageType type, ByteView payload, SendOptions options) {
    return impl_->send_to(to, FrameHeader{type, 0, 0}, payload, options);
}

bool Node::broadcast(MessageType type, ByteView payload, SendOptions options) {
    return impl_->broadcast_all(FrameHeader{type, 0, 0}, payload, options);
}

bool Node::peer_writable(const PeerId& id) const { return impl_->peer_writable(id); }

void Node::set_send_ceiling(const PeerId& id, uint64_t bits_per_second) {
    impl_->set_send_ceiling(id, bits_per_second);
}

void Node::on(std::string_view channel, MessageHandler cb) {
    impl_->router_.on_channel(channel, std::move(cb));
}
void Node::on(MessageType type, MessageHandler cb) { impl_->router_.on_type(type, std::move(cb)); }
void Node::on_with_deadline(MessageType type, DeadlineMessageHandler cb) {
    impl_->router_.on_type(type, std::move(cb));
}

void Node::on_peer_connected(PeerEventHandler cb) { impl_->peer_connected_.add(std::move(cb)); }
void Node::on_peer_disconnected(PeerDisconnectHandler cb) { impl_->peer_disconnected_.add(std::move(cb)); }
void Node::on_dial_failed(DialFailedHandler cb) { impl_->dial_failed_.add(std::move(cb)); }
void Node::on_peer_writable(PeerEventHandler cb) { impl_->peer_writable_.add(std::move(cb)); }
void Node::on_peer_rerouted(PeerEventHandler cb) { impl_->peer_rerouted_.add(std::move(cb)); }
void Node::on_peer_moved(PeerEventHandler cb) { impl_->peer_moved_.add(std::move(cb)); }
void Node::on_peer_path(PeerPathHandler cb) { impl_->peer_path_.add(std::move(cb)); }
void Node::on_live_outcome(MessageType type, LiveOutcomeHandler cb) {
    impl_->live_outcome_.add([type, cb = std::move(cb)](const Peer& peer, const LiveOutcome& outcome) {
        if (outcome.type == type) cb(peer, outcome.tag, outcome.delivered);
    });
}

// ── Peer handle methods (defined here for the full Node) ────────────────

bool Peer::send(std::string_view channel, ByteView payload, SendOptions options) const {
    // Deliberately by id, not by this handle's route. The route existed to skip the
    // directory lookup on the reply path — but answering "is there room?" needs the
    // peer's writability and its in-transit counter, both of which live in the
    // directory, so the lookup is unavoidable the moment send() has an answer to
    // give. Once it is being paid anyway, the captured route buys nothing and can
    // only be wrong: a handle outlives its connection (a relayed link superseded by
    // a direct one, a dial race, a reconnect), and sending on the superseded one
    // drops the message with nothing said. The peer is what the caller means.
    return node_->send(id_, channel, payload, options);
}

void Peer::disconnect() const {
    node_->impl_->route_close(route_);
}

std::optional<PeerInfo> Peer::info() const {
    return node_->impl_->peers_.info(id_);
}

} // namespace librats
