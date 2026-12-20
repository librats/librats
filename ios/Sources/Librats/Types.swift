import CLibrats
import Foundation

/// A peer's self-certifying id as 64-char lowercase hex. It *is* the peer's public
/// key, which is why authenticating a peer needs no PKI.
public typealias PeerID = String

/// A file transfer, numbered by the node that offered it.
public typealias TransferID = UInt64

/// A wire a dial can use. Both carry the same protocol under the same encrypted
/// handshake.
public enum Transport: Hashable, Sendable {
    /// The library's own reliable stream over one shared UDP socket: one NAT
    /// mapping for every peer, which is what makes hole punching possible.
    case udp
    /// One kernel socket per peer; the fallback for networks that block UDP.
    case tcp
}

/// What a connected peer's link runs on.
public enum PeerTransport: Hashable, Sendable {
    case udp, tcp
    /// Carried through another peer's connection (`enableRelay`). Encryption is
    /// still end to end.
    case relay
}

public enum Security: Hashable, Sendable {
    /// Noise XX: encrypted and authenticated (the default).
    case noise
    /// Everything in the clear, ids exchanged unauthenticated. Testing only.
    case plaintext
}

/// Congestion controller of every UDP connection; TCP is the kernel's.
public enum CongestionControl: Hashable, Sendable {
    /// BBRv3 (the default): holds its rate through loss that is not congestion --
    /// Wi-Fi, cellular, long paths.
    case bbr
    /// NewReno with HyStart++: backs off on every loss.
    case reno
}

/// Who dialed, or who is sending.
public enum Direction: Hashable, Sendable {
    /// This node dialed / this node sends.
    case outbound
    /// The peer dialed / this node receives.
    case inbound
}

/// Why a peer connection ended.
public enum CloseReason: Hashable, Sendable {
    /// This node disconnected it.
    case local
    case peerClosed
    case peerReset
    case connectFailed
    case handshakeFailed
    case protocolError
    /// This node kept sending while the peer's queue was past its limit. The one
    /// reason the application causes and can prevent: stop when
    /// `isWritable(_:)` says false, resume on `onPeerWritable`.
    case slowConsumer
    case shutdown
    /// Replaced by another connection to the same peer.
    case duplicate
    /// Inbound refused: `maxPeers` reached.
    case peerLimit
    /// A UDP connection went silent past `udpIdleTimeout`.
    case idleTimeout
    /// A dial racing over the other transport won.
    case dialSuperseded
    case unknown

    init(_ c: rats_close_reason_t) {
        switch c {
        case RATS_CLOSE_LOCAL:            self = .local
        case RATS_CLOSE_PEER_CLOSED:      self = .peerClosed
        case RATS_CLOSE_PEER_RESET:       self = .peerReset
        case RATS_CLOSE_CONNECT_FAILED:   self = .connectFailed
        case RATS_CLOSE_HANDSHAKE_FAILED: self = .handshakeFailed
        case RATS_CLOSE_PROTOCOL_ERROR:   self = .protocolError
        case RATS_CLOSE_SLOW_CONSUMER:    self = .slowConsumer
        case RATS_CLOSE_SHUTDOWN:         self = .shutdown
        case RATS_CLOSE_DUPLICATE:        self = .duplicate
        case RATS_CLOSE_PEER_LIMIT:       self = .peerLimit
        case RATS_CLOSE_IDLE_TIMEOUT:     self = .idleTimeout
        case RATS_CLOSE_DIAL_SUPERSEDED:  self = .dialSuperseded
        default:                          self = .unknown
        }
    }
}

/// What the mesh has shown about this node's own NAT, from where UDP peers report
/// seeing its socket.
public enum NatMapping: Hashable, Sendable {
    /// Not enough independent observations yet.
    case unknown
    /// No NAT in the path.
    case open
    /// One external port for every peer: hole punching can work.
    case endpointIndependent
    /// A new mapping per peer (symmetric NAT): hole punching cannot work from here.
    case endpointDependent
}

public enum LogLevel: Hashable, Sendable {
    case debug, info, warn, error
}

/// A connected peer as this node sees it.
public struct PeerInfo: Hashable, Sendable {
    public let transport: PeerTransport
    /// Transports the peer says it accepts; empty if it did not say.
    public let transports: Set<Transport>
    public let direction: Direction
    /// Where the peer can be dialed, "ip:port" or "[ip]:port"; nil until known.
    public let address: String?

    init(_ c: rats_peer_info_t) {
        switch c.transport {
        case RATS_TRANSPORT_UDP:   transport = .udp
        case RATS_TRANSPORT_RELAY: transport = .relay
        default:                   transport = .tcp
        }
        transports = Set(transportMask: c.transports)
        direction = c.direction == RATS_DIRECTION_INBOUND ? .inbound : .outbound
        let text = withUnsafeBytes(of: c.address) { raw in
            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
        }
        address = text.isEmpty ? nil : text
    }
}

/// What the transport knows about the path to one peer, for a sender that sizes
/// its output to the path (a live encoder). A new message waits behind
/// `queuedBytes`; `queuedBytes * 8 / bandwidthBps` is that wait in seconds. Over
/// TCP on Apple platforms, and over a relay, only `queuedBytes` and the live
/// counters are filled.
public struct PathStats: Hashable, Sendable {
    /// The congestion controller's estimate in bits per second; 0 until there is one.
    public let bandwidthBps: UInt64
    /// The sender was not filling the path, so `bandwidthBps` is a floor.
    public let appLimited: Bool
    /// Current release rate in bits per second; 0 when unpaced.
    public let pacingBps: UInt64
    /// Smoothed round trip.
    public let smoothedRTT: TimeInterval
    /// Lowest round trip seen: the path without queues.
    public let minRTT: TimeInterval
    /// Accepted for the peer, not yet sent.
    public let queuedBytes: UInt64
    /// Sent, not yet acknowledged.
    public let bytesInFlight: UInt64
    /// Share of bytes lost over the last sample interval, 0...1.
    public let loss: Double
    public let bytesDelivered: UInt64
    public let bytesLost: UInt64
    /// Live messages sent since the connection opened.
    public let liveSent: UInt64
    /// Of those, dropped because their lifetime ran out.
    public let liveExpired: UInt64
    /// Forward-error-correction bytes sent with live messages on a lossy path.
    public let liveRepairBytes: UInt64

    init(_ c: rats_path_stats_t) {
        bandwidthBps = c.bandwidth_bps
        appLimited = c.app_limited != 0
        pacingBps = c.pacing_bps
        smoothedRTT = TimeInterval(c.srtt_us) / 1_000_000
        minRTT = TimeInterval(c.min_rtt_us) / 1_000_000
        queuedBytes = c.queued_bytes
        bytesInFlight = c.bytes_in_flight
        loss = c.loss
        bytesDelivered = c.bytes_delivered
        bytesLost = c.bytes_lost
        liveSent = c.live_sent
        liveExpired = c.live_expired
        liveRepairBytes = c.live_repair_bytes
    }
}

// MARK: - file transfer

/// An incoming transfer waiting for an answer. Answer every offer, with
/// `acceptFile` or `rejectFile`: an ignored one occupies the sender until it
/// times out.
public struct FileOffer: Hashable, Sendable {
    public let peer: PeerID
    public let transferID: TransferID
    /// The file or directory name as the sender declared it. It comes from the
    /// peer: the library checks paths inside a transfer against traversal, but
    /// sanitise this yourself before building a path or a label out of it.
    public let name: String
    /// Total bytes across all files.
    public let size: UInt64
    public let isDirectory: Bool
}

public enum FileTransferStatus: Hashable, Sendable {
    case pending, active, paused, completed, failed, cancelled

    init(_ c: rats_file_status_t) {
        switch c {
        case RATS_FILE_PENDING:   self = .pending
        case RATS_FILE_ACTIVE:    self = .active
        case RATS_FILE_PAUSED:    self = .paused
        case RATS_FILE_COMPLETED: self = .completed
        case RATS_FILE_CANCELLED: self = .cancelled
        default:                  self = .failed
        }
    }
}

/// A progress snapshot of a transfer in either direction.
public struct FileProgress: Hashable, Sendable {
    public let transferID: TransferID
    public let peer: PeerID
    /// `.outbound`: this node sends; `.inbound`: it receives.
    public let direction: Direction
    public let status: FileTransferStatus
    public let bytesTransferred: UInt64
    public let totalBytes: UInt64
    public let filesCompleted: Int
    public let totalFiles: Int
    /// Recent, smoothed.
    public let bytesPerSecond: Double

    /// Completion in 0...1.
    public var fractionCompleted: Double {
        totalBytes == 0 ? 0 : Double(bytesTransferred) / Double(totalBytes)
    }

    init(_ c: rats_file_progress_t) {
        transferID = c.transfer_id
        peer = c.peer_id.map { String(cString: $0) } ?? ""
        direction = c.direction == RATS_DIRECTION_INBOUND ? .inbound : .outbound
        status = FileTransferStatus(c.status)
        bytesTransferred = c.bytes_transferred
        totalBytes = c.total_bytes
        filesCompleted = Int(c.files_completed)
        totalFiles = Int(c.total_files)
        bytesPerSecond = c.rate_bytes_per_sec
    }
}

/// A transfer that finished, either way. Check `success`: a failed integrity
/// check or a disk error ends up here too.
public struct FileCompletion: Hashable, Sendable {
    public let transferID: TransferID
    public let peer: PeerID
    public let success: Bool
    /// The destination on the receiving side, the source on the sending side.
    public let path: String
}

// MARK: - conversions

// RATS_TRANSPORT_MASK_* from rats.h.
let transportMaskTCP: UInt32 = 0x1
let transportMaskUDP: UInt32 = 0x2

extension Set where Element == Transport {
    init(transportMask mask: UInt32) {
        self.init()
        if mask & transportMaskUDP != 0 { insert(.udp) }
        if mask & transportMaskTCP != 0 { insert(.tcp) }
    }

    var transportMask: UInt32 {
        (contains(.udp) ? transportMaskUDP : 0) | (contains(.tcp) ? transportMaskTCP : 0)
    }
}

extension Transport {
    var cValue: rats_transport_t { self == .tcp ? RATS_TRANSPORT_TCP : RATS_TRANSPORT_UDP }
}

extension NatMapping {
    init(_ c: rats_nat_mapping_t) {
        switch c {
        case RATS_NAT_OPEN:                 self = .open
        case RATS_NAT_ENDPOINT_INDEPENDENT: self = .endpointIndependent
        case RATS_NAT_ENDPOINT_DEPENDENT:   self = .endpointDependent
        default:                            self = .unknown
        }
    }
}

extension LogLevel {
    init(_ c: rats_log_level_t) {
        switch c {
        case RATS_LOG_DEBUG: self = .debug
        case RATS_LOG_INFO:  self = .info
        case RATS_LOG_WARN:  self = .warn
        default:             self = .error
        }
    }

    var cValue: rats_log_level_t {
        switch self {
        case .debug: return RATS_LOG_DEBUG
        case .info:  return RATS_LOG_INFO
        case .warn:  return RATS_LOG_WARN
        case .error: return RATS_LOG_ERROR
        }
    }
}
