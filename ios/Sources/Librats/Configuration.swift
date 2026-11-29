import CLibrats
import Foundation

extension RatsNode {
    /// Node configuration. Every property starts at the library default, so
    /// `Configuration()` is a complete one; set only what you change.
    public struct Configuration: Sendable {
        // — identity —

        /// Application id bound into the Noise handshake. Peers with a different
        /// one cannot connect, so every platform of one app must use the same
        /// string. nil: "librats/1.0".
        public var protocolName: String?
        /// Where the node keeps its state: the keypair (so its `PeerID` survives
        /// restarts), the DHT routing table, the reconnect list. On iOS pass a
        /// directory inside the sandbox, Application Support for instance. nil: a
        /// new identity every run.
        public var dataDirectory: URL?
        public var security: Security = .noise

        // — listening —

        /// Shared by both transports; 0 picks an ephemeral port.
        public var listenPort: UInt16 = 0
        /// nil: "::", every interface over IPv6 and IPv4.
        public var bindAddress: String?
        /// Only dial out; accept no inbound connections.
        public var dialOnly = false
        /// Cap on established peers, enforced on inbound; 0 is unlimited.
        public var maxPeers = 0

        // — transports —

        /// Transports to run. Must not be empty.
        public var transports: Set<Transport> = [.udp, .tcp]
        /// Tried first by a dial; must be among `transports`. nil: UDP when it
        /// runs, else TCP.
        public var preferredTransport: Transport?
        /// How long the preferred transport dials alone before the other is
        /// raced. nil: 1.2 s; `.infinity`: never.
        public var transportFallback: TimeInterval?

        // — sending —

        /// Bytes a peer's queue may hold before a sender that keeps going has it
        /// dropped (`CloseReason.slowConsumer`); `isWritable(_:)` turns false at a
        /// quarter of it. Not a message size limit. nil: 8 MiB.
        public var sendQueueLimit: Int?
        /// How often each peer's path is sampled for `pathStats(for:)`. nil: only
        /// while an `onPeerPath` handler is registered, then every 0.1 s.
        public var pathSampleInterval: TimeInterval?

        // — UDP transport —

        public var congestionControl: CongestionControl = .bbr
        /// Ceiling one connection's flow-control window grows to (it starts at
        /// 1 MiB); throughput is bounded by window / round trip. nil: 16 MiB.
        public var udpReceiveWindow: Int?
        /// Bytes all connections together may hold out of order. nil: 64 MiB.
        public var udpReceiveBudget: Int?
        /// Kernel segmentation offload where the OS has it.
        public var udpOffload = true
        /// Silence after which a UDP connection is closed as lost
        /// (`CloseReason.idleTimeout`); keep-alives go out four times within it.
        /// Shorter notices a vanished peer sooner, longer wakes the radio less.
        /// nil: 45 s.
        public var udpIdleTimeout: TimeInterval?

        // — runtime —

        /// I/O threads; nil: 1, plenty for a phone.
        public var reactorThreads: Int?
        /// Watch for interface and address changes (Wi-Fi to cellular and back)
        /// so subsystems can react. Costs one mostly idle thread.
        public var networkMonitor = true

        public init() {}

        /// `body` with this configuration as a `rats_config_t`. The C strings live
        /// only for the call, which is enough: rats_create() copies them.
        func withCConfig<R>(_ body: (UnsafePointer<rats_config_t>) -> R) -> R {
            withOptionalCString(protocolName) { proto in
                withOptionalCString(bindAddress) { bind in
                    withOptionalPath(dataDirectory) { dir in
                        var c = rats_config_t()
                        c.`protocol` = proto
                        c.data_dir = dir
                        c.security = security == .plaintext ? RATS_SECURITY_PLAINTEXT : RATS_SECURITY_NOISE
                        c.listen_port = listenPort
                        c.bind_address = bind
                        c.dial_only = dialOnly ? 1 : 0
                        c.max_peers = Swift.max(0, maxPeers)
                        // An empty set stays 0 here, which the C ABI reads as
                        // "both"; RatsNode.init refuses it before getting this far.
                        c.transports = transports.transportMask
                        c.preferred_transport = (preferredTransport
                            ?? (transports.contains(.udp) ? .udp : .tcp)).cValue
                        if let fallback = transportFallback {
                            c.transport_fallback_ms = fallback == .infinity ? 0xFFFF_FFFF
                                                                            : milliseconds(fallback)
                        }
                        c.send_queue_limit = Swift.max(0, sendQueueLimit ?? 0)
                        c.path_sample_ms = milliseconds(pathSampleInterval ?? 0)
                        c.congestion_control = congestionControl == .reno ? RATS_CONGESTION_RENO
                                                                          : RATS_CONGESTION_BBR
                        c.udp_receive_window = Swift.max(0, udpReceiveWindow ?? 0)
                        c.udp_receive_budget = Swift.max(0, udpReceiveBudget ?? 0)
                        c.disable_udp_offload = udpOffload ? 0 : 1
                        c.udp_idle_timeout_ms = milliseconds(udpIdleTimeout ?? 0)
                        c.reactor_threads = Swift.max(0, reactorThreads ?? 0)
                        c.disable_network_monitor = networkMonitor ? 0 : 1
                        return withUnsafePointer(to: c) { body($0) }
                    }
                }
            }
        }
    }
}

private func withOptionalPath<R>(_ url: URL?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
    guard let url else { return body(nil) }
    return url.withUnsafeFileSystemRepresentation(body)
}
