use std::ffi::CString;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use librats_sys as sys;

use crate::ffi::{millis, path_cstring};
use crate::{CongestionControl, Error, Result, Security, Transport, Transports};

/// How a [`Node`](crate::Node) is set up. Fixed once the node is created.
///
/// `Config::default()` is a working node: a new identity every run, an
/// ephemeral port on every interface, both transports. Every `None` is the
/// library's default, named on the field.
///
/// ```
/// let config = librats::Config {
///     protocol: Some("myapp/1.0".into()),
///     listen_port: 7000,
///     ..Default::default()
/// };
/// ```
#[derive(Debug, Clone)]
pub struct Config {
    // — identity —
    /// The application id bound into the handshake, e.g. `"myapp/1.0"`. Peers
    /// with a different one cannot connect. `None` is `"librats/1.0"`.
    pub protocol: Option<String>,
    /// Where the node keeps its identity key, DHT routing table and reconnect
    /// list. `None` gives a new identity every run.
    pub data_dir: Option<PathBuf>,
    /// Both ends must agree. Noise by default.
    pub security: Security,

    // — listening —
    /// Shared by both transports; 0 is an ephemeral port. A port that is taken
    /// is not fatal: the node tries the next four, so read the real one from
    /// [`Node::listen_port`](crate::Node::listen_port).
    pub listen_port: u16,
    /// `None` listens on every interface, IPv4 and IPv6.
    pub bind_address: Option<IpAddr>,
    /// No listener: outbound connections only.
    pub dial_only: bool,
    /// Cap on established peers, enforced on inbound; 0 is unlimited.
    pub max_peers: usize,

    // — transports —
    /// Which transports to run. Both by default.
    pub transports: Transports,
    /// Tried first by a dial; UDP by default. [`Transport::Relay`] is refused.
    pub preferred_transport: Transport,
    /// How long the preferred transport dials alone before the other is
    /// raced. `None` is 1200 ms; [`Duration::MAX`] never races.
    pub transport_fallback: Option<Duration>,

    // — sending —
    /// Bytes a peer's send queue may hold before a sender that keeps going has
    /// the peer dropped ([`CloseReason::SlowConsumer`](crate::CloseReason::SlowConsumer));
    /// [`Node::is_writable`](crate::Node::is_writable) turns false at a quarter
    /// of it. Not a message size limit. `None` is 8 MiB.
    pub send_queue_limit: Option<usize>,
    /// How often each peer's path is sampled for
    /// [`Node::path_stats`](crate::Node::path_stats). `None` samples only
    /// while an [`on_peer_path`](crate::Node::on_peer_path) handler exists,
    /// every 100 ms.
    pub path_sample_interval: Option<Duration>,

    // — UDP transport —
    pub congestion_control: CongestionControl,
    /// Ceiling one connection's flow-control window grows to (it starts at
    /// 1 MiB); throughput is bounded by window / round trip. `None` is 16 MiB.
    pub udp_receive_window: Option<usize>,
    /// Bytes all connections together may hold out of order. `None` is 64 MiB.
    pub udp_receive_budget: Option<usize>,
    /// Kernel segmentation offload (UDP_SEGMENT/GRO, USO/URO). On by default;
    /// turn it off for comparison or on a host where it misbehaves.
    pub udp_offload: bool,
    /// Silence after which a UDP connection is closed as lost
    /// ([`CloseReason::IdleTimeout`](crate::CloseReason::IdleTimeout)). `None`
    /// is 45 s.
    pub udp_idle_timeout: Option<Duration>,

    // — runtime —
    /// I/O threads. `None` is 1, enough for thousands of peers.
    pub reactor_threads: Option<usize>,
    /// Watch the host for interface and address changes. On by default; off
    /// saves one mostly idle thread.
    pub network_monitor: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            protocol: None,
            data_dir: None,
            security: Security::Noise,
            listen_port: 0,
            bind_address: None,
            dial_only: false,
            max_peers: 0,
            transports: Transports::BOTH,
            preferred_transport: Transport::Udp,
            transport_fallback: None,
            send_queue_limit: None,
            path_sample_interval: None,
            congestion_control: CongestionControl::Bbr,
            udp_receive_window: None,
            udp_receive_budget: None,
            udp_offload: true,
            udp_idle_timeout: None,
            reactor_threads: None,
            network_monitor: true,
        }
    }
}

impl Config {
    /// Fill a `rats_config_t` and hand it to `f`; the strings it points to live
    /// until `f` returns.
    pub(crate) fn with_c<R>(&self, f: impl FnOnce(&sys::rats_config_t) -> R) -> Result<R> {
        let cstring = |s: &str| CString::new(s).map_err(|_| Error::InvalidArgument);
        let protocol = self.protocol.as_deref().map(cstring).transpose()?;
        let data_dir = self.data_dir.as_deref().map(path_cstring).transpose()?;
        let bind_address = self.bind_address.map(|a| cstring(&a.to_string())).transpose()?;
        let ptr = |s: &Option<CString>| s.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());

        // A transport set the caller emptied would read as 0, which the C ABI
        // takes as "both". Refuse it here, as the library refuses "none".
        if self.transports.is_empty() {
            return Err(Error::Create);
        }

        let c = sys::rats_config_t {
            protocol: ptr(&protocol),
            data_dir: ptr(&data_dir),
            security: match self.security {
                Security::Noise => sys::RATS_SECURITY_NOISE,
                Security::Plaintext => sys::RATS_SECURITY_PLAINTEXT,
            },
            listen_port: self.listen_port,
            bind_address: ptr(&bind_address),
            dial_only: self.dial_only.into(),
            max_peers: self.max_peers,
            transports: self.transports.bits(),
            preferred_transport: self.preferred_transport.to_c(),
            transport_fallback_ms: match self.transport_fallback {
                None => 0,
                Some(Duration::MAX) => sys::RATS_FALLBACK_NEVER,
                // RATS_FALLBACK_NEVER - 1 is the longest finite wait.
                Some(d) => millis(d).min(sys::RATS_FALLBACK_NEVER - 1),
            },
            send_queue_limit: self.send_queue_limit.unwrap_or(0),
            path_sample_ms: self.path_sample_interval.map_or(0, millis),
            congestion_control: match self.congestion_control {
                CongestionControl::Bbr => sys::RATS_CONGESTION_BBR,
                CongestionControl::Reno => sys::RATS_CONGESTION_RENO,
            },
            udp_receive_window: self.udp_receive_window.unwrap_or(0),
            udp_receive_budget: self.udp_receive_budget.unwrap_or(0),
            disable_udp_offload: (!self.udp_offload).into(),
            udp_idle_timeout_ms: self.udp_idle_timeout.map_or(0, millis),
            reactor_threads: self.reactor_threads.unwrap_or(0),
            disable_network_monitor: (!self.network_monitor).into(),
        };
        Ok(f(&c))
    }
}
