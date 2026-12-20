use std::ffi::{c_char, CStr};
use std::fmt;
use std::net::SocketAddr;
use std::ops::{BitOr, BitOrAssign};
use std::path::PathBuf;
use std::time::Duration;

use librats_sys as sys;

use crate::PeerId;

/// How connections are secured. Both ends must agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Security {
    /// Noise XX: encrypted and authenticated.
    #[default]
    Noise,
    /// No encryption; ids are exchanged in the clear. For testing.
    Plaintext,
}

/// The wire a peer connection runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Transport {
    /// librats' own reliable transport over one shared UDP socket.
    #[default]
    Udp,
    /// One kernel socket per peer.
    Tcp,
    /// Carried through another peer's connection
    /// ([`Node::enable_relay`](crate::Node::enable_relay)). Only ever reported:
    /// a dial cannot prefer it, and a configuration that does is refused.
    Relay,
}

impl Transport {
    pub(crate) fn to_c(self) -> sys::rats_transport_t {
        match self {
            Transport::Udp => sys::RATS_TRANSPORT_UDP,
            Transport::Tcp => sys::RATS_TRANSPORT_TCP,
            Transport::Relay => sys::RATS_TRANSPORT_RELAY,
        }
    }

    pub(crate) fn from_c(t: sys::rats_transport_t) -> Self {
        match t {
            sys::RATS_TRANSPORT_TCP => Transport::Tcp,
            sys::RATS_TRANSPORT_RELAY => Transport::Relay,
            _ => Transport::Udp,
        }
    }
}

/// A set of the two dialable transports.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Transports(u32);

impl Transports {
    pub const NONE: Transports = Transports(0);
    pub const TCP: Transports = Transports(sys::RATS_TRANSPORT_MASK_TCP);
    pub const UDP: Transports = Transports(sys::RATS_TRANSPORT_MASK_UDP);
    pub const BOTH: Transports = Transports(sys::RATS_TRANSPORT_MASK_TCP | sys::RATS_TRANSPORT_MASK_UDP);

    pub const fn contains(self, other: Transports) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(crate) const fn bits(self) -> u32 {
        self.0
    }

    pub(crate) const fn from_bits(bits: u32) -> Self {
        Transports(bits & Self::BOTH.0)
    }
}

impl BitOr for Transports {
    type Output = Transports;
    fn bitor(self, rhs: Transports) -> Transports {
        Transports(self.0 | rhs.0)
    }
}

impl BitOrAssign for Transports {
    fn bitor_assign(&mut self, rhs: Transports) {
        self.0 |= rhs.0;
    }
}

impl fmt::Debug for Transports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut set = f.debug_set();
        if self.contains(Transports::UDP) {
            set.entry(&Transport::Udp);
        }
        if self.contains(Transports::TCP) {
            set.entry(&Transport::Tcp);
        }
        set.finish()
    }
}

/// The congestion controller of every UDP connection. TCP uses the kernel's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CongestionControl {
    /// BBRv3: holds its rate through loss that is not congestion (Wi-Fi,
    /// mobile, long paths).
    #[default]
    Bbr,
    /// NewReno with HyStart++: backs off on every loss.
    Reno,
}

/// Who opened a connection, or which way a transfer goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// We dialed it, or we send.
    Outbound,
    /// It dialed us, or we receive.
    Inbound,
}

impl Direction {
    pub(crate) fn from_c(d: sys::rats_direction_t) -> Self {
        if d == sys::RATS_DIRECTION_INBOUND {
            Direction::Inbound
        } else {
            Direction::Outbound
        }
    }
}

/// Why a peer connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CloseReason {
    /// We disconnected it.
    Local,
    /// The peer closed cleanly.
    PeerClosed,
    /// Connection reset, or a socket error.
    PeerReset,
    /// The dial never completed.
    ConnectFailed,
    /// The secure handshake failed or timed out (also: a different protocol).
    HandshakeFailed,
    /// A malformed frame, or a decryption failure.
    ProtocolError,
    /// We kept sending while the peer's queue was past its limit. The one
    /// reason the application causes: stop when
    /// [`Node::is_writable`](crate::Node::is_writable) turns false after a
    /// send, and resume on
    /// [`Node::on_peer_writable`](crate::Node::on_peer_writable).
    SlowConsumer,
    /// The node is stopping.
    Shutdown,
    /// Replaced by another connection to the same peer.
    Duplicate,
    /// Inbound refused: the peer limit is reached.
    PeerLimit,
    /// A UDP connection went silent.
    IdleTimeout,
    /// A dial racing over the other transport won.
    DialSuperseded,
    /// A code this version of the crate does not know.
    Unknown(i32),
}

impl CloseReason {
    pub(crate) fn from_c(r: sys::rats_close_reason_t) -> Self {
        match r {
            sys::RATS_CLOSE_LOCAL => CloseReason::Local,
            sys::RATS_CLOSE_PEER_CLOSED => CloseReason::PeerClosed,
            sys::RATS_CLOSE_PEER_RESET => CloseReason::PeerReset,
            sys::RATS_CLOSE_CONNECT_FAILED => CloseReason::ConnectFailed,
            sys::RATS_CLOSE_HANDSHAKE_FAILED => CloseReason::HandshakeFailed,
            sys::RATS_CLOSE_PROTOCOL_ERROR => CloseReason::ProtocolError,
            sys::RATS_CLOSE_SLOW_CONSUMER => CloseReason::SlowConsumer,
            sys::RATS_CLOSE_SHUTDOWN => CloseReason::Shutdown,
            sys::RATS_CLOSE_DUPLICATE => CloseReason::Duplicate,
            sys::RATS_CLOSE_PEER_LIMIT => CloseReason::PeerLimit,
            sys::RATS_CLOSE_IDLE_TIMEOUT => CloseReason::IdleTimeout,
            sys::RATS_CLOSE_DIAL_SUPERSEDED => CloseReason::DialSuperseded,
            other => CloseReason::Unknown(other),
        }
    }
}

/// What the mesh has shown about this node's own NAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NatMapping {
    /// Not enough independent observations yet.
    Unknown,
    /// No NAT in the path.
    Open,
    /// One external port for every peer: hole punching can work.
    EndpointIndependent,
    /// A new mapping per peer (symmetric NAT): hole punching cannot work.
    EndpointDependent,
}

impl NatMapping {
    pub(crate) fn from_c(m: sys::rats_nat_mapping_t) -> Self {
        match m {
            sys::RATS_NAT_OPEN => NatMapping::Open,
            sys::RATS_NAT_ENDPOINT_INDEPENDENT => NatMapping::EndpointIndependent,
            sys::RATS_NAT_ENDPOINT_DEPENDENT => NatMapping::EndpointDependent,
            _ => NatMapping::Unknown,
        }
    }
}

/// Process-wide log threshold, for [`set_log_level`](crate::set_log_level).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub(crate) fn to_c(self) -> sys::rats_log_level_t {
        match self {
            LogLevel::Debug => sys::RATS_LOG_DEBUG,
            LogLevel::Info => sys::RATS_LOG_INFO,
            LogLevel::Warn => sys::RATS_LOG_WARN,
            LogLevel::Error => sys::RATS_LOG_ERROR,
        }
    }

    pub(crate) fn from_c(level: sys::rats_log_level_t) -> Self {
        match level {
            sys::RATS_LOG_DEBUG => LogLevel::Debug,
            sys::RATS_LOG_INFO => LogLevel::Info,
            sys::RATS_LOG_WARN => LogLevel::Warn,
            _ => LogLevel::Error,
        }
    }
}

/// A connected peer, from [`Node::peer_info`](crate::Node::peer_info).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerInfo {
    /// The wire this connection runs on.
    pub transport: Transport,
    /// The transports the peer says it accepts; empty if it did not say.
    pub transports: Transports,
    pub direction: Direction,
    /// Where the peer can be dialed; `None` until it has said.
    pub address: Option<SocketAddr>,
}

impl PeerInfo {
    pub(crate) fn from_c(c: &sys::rats_peer_info_t) -> Self {
        // The library NUL-terminates `address`; stop at the array's end anyway.
        let bytes: Vec<u8> = c
            .address
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| b as u8)
            .collect();
        let address = std::str::from_utf8(&bytes).ok().and_then(|s| s.parse().ok());
        PeerInfo {
            transport: Transport::from_c(c.transport),
            transports: Transports::from_bits(c.transports),
            direction: Direction::from_c(c.direction),
            address,
        }
    }
}

/// What the transport knows about the path to one peer.
///
/// Rates are in bits per second. A new message waits behind `queued_bytes`, so
/// `queued_bytes * 8 / bandwidth_bps` is that wait in seconds. Over TCP the path
/// figures are the kernel's and exist on Linux only; elsewhere, and over a
/// relay, only `queued_bytes` and the live-message counters are filled.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct PathStats {
    /// The congestion controller's estimate; 0 = none yet.
    pub bandwidth_bps: u64,
    /// The sender was not filling the path, so the estimate is a floor.
    pub app_limited: bool,
    /// Current release rate; 0 = unpaced.
    pub pacing_bps: u64,
    /// Smoothed round trip.
    pub srtt: Duration,
    /// Lowest round trip seen: the path without queues.
    pub min_rtt: Duration,
    /// Accepted for the peer, not yet sent.
    pub queued_bytes: u64,
    /// Sent, not yet acknowledged.
    pub bytes_in_flight: u64,
    /// Share of bytes lost over the last interval, 0..1.
    pub loss: f64,
    /// Acknowledged since the connection opened.
    pub bytes_delivered: u64,
    /// Declared lost since the connection opened.
    pub bytes_lost: u64,
    /// Live messages sent since the connection opened.
    pub live_sent: u64,
    /// Of those, dropped because their lifetime ran out.
    pub live_expired: u64,
    /// Forward-error-correction bytes sent with live messages on a lossy path.
    pub live_repair_bytes: u64,
}

impl PathStats {
    pub(crate) fn from_c(c: &sys::rats_path_stats_t) -> Self {
        PathStats {
            bandwidth_bps: c.bandwidth_bps,
            app_limited: c.app_limited != 0,
            pacing_bps: c.pacing_bps,
            srtt: Duration::from_micros(c.srtt_us.into()),
            min_rtt: Duration::from_micros(c.min_rtt_us.into()),
            queued_bytes: c.queued_bytes,
            bytes_in_flight: c.bytes_in_flight,
            loss: c.loss,
            bytes_delivered: c.bytes_delivered,
            bytes_lost: c.bytes_lost,
            live_sent: c.live_sent,
            live_expired: c.live_expired,
            live_repair_bytes: c.live_repair_bytes,
        }
    }
}

/// Identifies a file transfer together with the peer on the other end. Ids
/// count up from 1 per sender.
pub type TransferId = u64;

/// An incoming file or directory, waiting for
/// [`Node::accept_file`](crate::Node::accept_file) or
/// [`Node::reject_file`](crate::Node::reject_file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOffer {
    pub peer: PeerId,
    pub transfer_id: TransferId,
    /// The name the sender gave it. It comes from the peer: never use it as a
    /// path without checking it.
    pub name: String,
    /// Total bytes, for a directory of all its files.
    pub size: u64,
    pub is_directory: bool,
}

/// The state of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileStatus {
    /// Offered, not answered yet.
    Pending,
    Active,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

impl FileStatus {
    pub(crate) fn from_c(s: sys::rats_file_status_t) -> Self {
        match s {
            sys::RATS_FILE_PENDING => FileStatus::Pending,
            sys::RATS_FILE_PAUSED => FileStatus::Paused,
            sys::RATS_FILE_COMPLETED => FileStatus::Completed,
            sys::RATS_FILE_FAILED => FileStatus::Failed,
            sys::RATS_FILE_CANCELLED => FileStatus::Cancelled,
            _ => FileStatus::Active,
        }
    }
}

/// Progress of a transfer, in either direction.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FileProgress {
    pub peer: PeerId,
    pub transfer_id: TransferId,
    /// `Outbound` when we send, `Inbound` when we receive.
    pub direction: Direction,
    pub status: FileStatus,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub files_completed: u32,
    pub total_files: u32,
    /// Recent, smoothed.
    pub bytes_per_second: f64,
}

/// The end of a transfer, in either direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileCompletion {
    pub peer: PeerId,
    pub transfer_id: TransferId,
    pub success: bool,
    /// Where the file or directory was written (receiving), or read from
    /// (sending).
    pub path: PathBuf,
}

/// `Some(&str)` for a NUL-terminated string from the library, replacing bytes
/// that are not UTF-8 (a peer chose them).
///
/// # Safety
/// `ptr` is NULL or valid for the duration of the borrow.
pub(crate) unsafe fn lossy<'a>(ptr: *const c_char) -> std::borrow::Cow<'a, str> {
    if ptr.is_null() {
        return "".into();
    }
    CStr::from_ptr(ptr).to_string_lossy()
}

#[cfg(feature = "bittorrent")]
pub use bittorrent::*;

#[cfg(feature = "bittorrent")]
mod bittorrent {
    use librats_sys as sys;

    /// Whether BitTorrent connections are obfuscated (MSE/PE).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub enum BtEncryption {
        /// Obfuscate first, fall back to plaintext.
        #[default]
        Enabled,
        /// Obfuscated connections only.
        Forced,
        /// Plaintext only.
        Disabled,
    }

    impl BtEncryption {
        pub(crate) fn to_c(self) -> sys::rats_bt_encryption_t {
            match self {
                BtEncryption::Enabled => sys::RATS_BT_ENC_ENABLED,
                BtEncryption::Forced => sys::RATS_BT_ENC_FORCED,
                BtEncryption::Disabled => sys::RATS_BT_ENC_DISABLED,
            }
        }
    }

    /// Configuration of the BitTorrent client.
    #[derive(Debug, Clone, Default)]
    pub struct BtConfig {
        /// 0 is an ephemeral port.
        pub listen_port: u16,
        /// Where downloads go when a call names no path; `None` is ".".
        pub download_path: Option<std::path::PathBuf>,
        pub outgoing_encryption: BtEncryption,
        pub incoming_encryption: BtEncryption,
        /// Dial over TCP only.
        pub disable_outgoing_utp: bool,
        /// Never answer uTP.
        pub disable_incoming_utp: bool,
    }
}
