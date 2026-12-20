//! Raw FFI declarations for `librats/bindings/rats.h`, the C ABI of librats.
//!
//! This crate also builds the C++ core and links it (see `build.rs`). Use the
//! safe `librats` crate unless you need the C ABI itself; the comments in
//! rats.h are the reference for every function here.
//!
//! The declarations are written by hand. The C enums are `c_int` type aliases
//! with constants rather than Rust enums, because the library may hand back a
//! value a Rust enum has no variant for. A test compares every struct's size
//! and field offsets with what the C compiler produced (`layout.c`).

#![no_std]
#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_void};
use core::marker::{PhantomData, PhantomPinned};

/// The node behind a [`rats_t`]. Opaque.
#[repr(C)]
pub struct rats_node {
    _data: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

pub type rats_t = *mut rats_node;

// ─── Results ────────────────────────────────────────────────────────────────

pub type rats_error_t = c_int;
pub const RATS_OK: rats_error_t = 0;
pub const RATS_ERR_INVALID_ARG: rats_error_t = 1;
pub const RATS_ERR_NOT_STARTED: rats_error_t = 2;
pub const RATS_ERR_ALREADY_STARTED: rats_error_t = 3;
pub const RATS_ERR_NOT_ENABLED: rats_error_t = 4;
pub const RATS_ERR_NO_SUCH_PEER: rats_error_t = 5;
pub const RATS_ERR_NOT_FOUND: rats_error_t = 6;
pub const RATS_ERR_DECLINED: rats_error_t = 7;
pub const RATS_ERR_BIND: rats_error_t = 8;
pub const RATS_ERR_INTERNAL: rats_error_t = 9;

// ─── Enumerations ───────────────────────────────────────────────────────────

pub type rats_security_t = c_int;
pub const RATS_SECURITY_NOISE: rats_security_t = 0;
pub const RATS_SECURITY_PLAINTEXT: rats_security_t = 1;

pub type rats_transport_t = c_int;
pub const RATS_TRANSPORT_UDP: rats_transport_t = 0;
pub const RATS_TRANSPORT_TCP: rats_transport_t = 1;
pub const RATS_TRANSPORT_RELAY: rats_transport_t = 2;

pub const RATS_TRANSPORT_MASK_TCP: u32 = 0x1;
pub const RATS_TRANSPORT_MASK_UDP: u32 = 0x2;

pub type rats_congestion_t = c_int;
pub const RATS_CONGESTION_BBR: rats_congestion_t = 0;
pub const RATS_CONGESTION_RENO: rats_congestion_t = 1;

pub type rats_direction_t = c_int;
pub const RATS_DIRECTION_OUTBOUND: rats_direction_t = 0;
pub const RATS_DIRECTION_INBOUND: rats_direction_t = 1;

pub type rats_close_reason_t = c_int;
pub const RATS_CLOSE_LOCAL: rats_close_reason_t = 0;
pub const RATS_CLOSE_PEER_CLOSED: rats_close_reason_t = 1;
pub const RATS_CLOSE_PEER_RESET: rats_close_reason_t = 2;
pub const RATS_CLOSE_CONNECT_FAILED: rats_close_reason_t = 3;
pub const RATS_CLOSE_HANDSHAKE_FAILED: rats_close_reason_t = 4;
pub const RATS_CLOSE_PROTOCOL_ERROR: rats_close_reason_t = 5;
pub const RATS_CLOSE_SLOW_CONSUMER: rats_close_reason_t = 6;
pub const RATS_CLOSE_SHUTDOWN: rats_close_reason_t = 7;
pub const RATS_CLOSE_DUPLICATE: rats_close_reason_t = 8;
pub const RATS_CLOSE_PEER_LIMIT: rats_close_reason_t = 9;
pub const RATS_CLOSE_IDLE_TIMEOUT: rats_close_reason_t = 10;
pub const RATS_CLOSE_DIAL_SUPERSEDED: rats_close_reason_t = 11;

pub type rats_nat_mapping_t = c_int;
pub const RATS_NAT_UNKNOWN: rats_nat_mapping_t = 0;
pub const RATS_NAT_OPEN: rats_nat_mapping_t = 1;
pub const RATS_NAT_ENDPOINT_INDEPENDENT: rats_nat_mapping_t = 2;
pub const RATS_NAT_ENDPOINT_DEPENDENT: rats_nat_mapping_t = 3;

pub type rats_log_level_t = c_int;
pub const RATS_LOG_DEBUG: rats_log_level_t = 0;
pub const RATS_LOG_INFO: rats_log_level_t = 1;
pub const RATS_LOG_WARN: rats_log_level_t = 2;
pub const RATS_LOG_ERROR: rats_log_level_t = 3;

pub type rats_file_status_t = c_int;
pub const RATS_FILE_PENDING: rats_file_status_t = 0;
pub const RATS_FILE_ACTIVE: rats_file_status_t = 1;
pub const RATS_FILE_PAUSED: rats_file_status_t = 2;
pub const RATS_FILE_COMPLETED: rats_file_status_t = 3;
pub const RATS_FILE_FAILED: rats_file_status_t = 4;
pub const RATS_FILE_CANCELLED: rats_file_status_t = 5;

pub type rats_bt_encryption_t = c_int;
pub const RATS_BT_ENC_ENABLED: rats_bt_encryption_t = 0;
pub const RATS_BT_ENC_FORCED: rats_bt_encryption_t = 1;
pub const RATS_BT_ENC_DISABLED: rats_bt_encryption_t = 2;

// ─── Constants ──────────────────────────────────────────────────────────────

pub const RATS_FALLBACK_NEVER: u32 = 0xFFFF_FFFF;
pub const RATS_LIVE_MAX_LIFETIME_MS: u32 = 30_000;
pub const RATS_LIVE_MAX_PAYLOAD: u32 = 4 * 1024 * 1024;

// ─── Structs ────────────────────────────────────────────────────────────────

/// Zero in every field is the default; `Default` gives exactly that.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct rats_config_t {
    pub protocol: *const c_char,
    pub data_dir: *const c_char,
    pub security: rats_security_t,
    pub listen_port: u16,
    pub bind_address: *const c_char,
    pub dial_only: c_int,
    pub max_peers: usize,
    pub transports: u32,
    pub preferred_transport: rats_transport_t,
    pub transport_fallback_ms: u32,
    pub send_queue_limit: usize,
    pub path_sample_ms: u32,
    pub congestion_control: rats_congestion_t,
    pub udp_receive_window: usize,
    pub udp_receive_budget: usize,
    pub disable_udp_offload: c_int,
    pub udp_idle_timeout_ms: u32,
    pub reactor_threads: usize,
    pub disable_network_monitor: c_int,
}

impl Default for rats_config_t {
    fn default() -> Self {
        Self {
            protocol: core::ptr::null(),
            data_dir: core::ptr::null(),
            security: 0,
            listen_port: 0,
            bind_address: core::ptr::null(),
            dial_only: 0,
            max_peers: 0,
            transports: 0,
            preferred_transport: 0,
            transport_fallback_ms: 0,
            send_queue_limit: 0,
            path_sample_ms: 0,
            congestion_control: 0,
            udp_receive_window: 0,
            udp_receive_budget: 0,
            disable_udp_offload: 0,
            udp_idle_timeout_ms: 0,
            reactor_threads: 0,
            disable_network_monitor: 0,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct rats_peer_info_t {
    pub transport: rats_transport_t,
    pub transports: u32,
    pub direction: rats_direction_t,
    /// NUL-terminated "ip:port" or "[ip]:port"; empty until known.
    pub address: [c_char; 64],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct rats_path_stats_t {
    pub bandwidth_bps: u64,
    pub app_limited: c_int,
    pub pacing_bps: u64,
    pub srtt_us: u32,
    pub min_rtt_us: u32,
    pub queued_bytes: u64,
    pub bytes_in_flight: u64,
    pub loss: f64,
    pub bytes_delivered: u64,
    pub bytes_lost: u64,
    pub live_sent: u64,
    pub live_expired: u64,
    pub live_repair_bytes: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct rats_file_progress_t {
    pub transfer_id: u64,
    pub peer_id: *const c_char,
    pub direction: rats_direction_t,
    pub status: rats_file_status_t,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub files_completed: u32,
    pub total_files: u32,
    pub rate_bytes_per_sec: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct rats_bt_config_t {
    pub listen_port: u16,
    pub download_path: *const c_char,
    pub outgoing_encryption: rats_bt_encryption_t,
    pub incoming_encryption: rats_bt_encryption_t,
    pub disable_outgoing_utp: c_int,
    pub disable_incoming_utp: c_int,
}

// ─── Callbacks ──────────────────────────────────────────────────────────────

pub type rats_peer_cb = Option<unsafe extern "C" fn(user: *mut c_void, peer_id: *const c_char)>;
pub type rats_disconnect_cb = Option<
    unsafe extern "C" fn(user: *mut c_void, peer_id: *const c_char, reason: rats_close_reason_t),
>;
pub type rats_dial_failed_cb =
    Option<unsafe extern "C" fn(user: *mut c_void, address: *const c_char)>;
pub type rats_message_cb = Option<
    unsafe extern "C" fn(user: *mut c_void, peer_id: *const c_char, data: *const c_void, len: usize),
>;
pub type rats_path_cb = Option<
    unsafe extern "C" fn(user: *mut c_void, peer_id: *const c_char, stats: *const rats_path_stats_t),
>;
pub type rats_topic_cb = Option<
    unsafe extern "C" fn(
        user: *mut c_void,
        peer_id: *const c_char,
        topic: *const c_char,
        data: *const c_void,
        len: usize,
    ),
>;
pub type rats_json_cb =
    Option<unsafe extern "C" fn(user: *mut c_void, peer_id: *const c_char, json: *const c_char)>;
pub type rats_log_cb = Option<
    unsafe extern "C" fn(
        user: *mut c_void,
        level: rats_log_level_t,
        category: *const c_char,
        message: *const c_char,
    ),
>;
pub type rats_file_offer_cb = Option<
    unsafe extern "C" fn(
        user: *mut c_void,
        peer_id: *const c_char,
        transfer_id: u64,
        name: *const c_char,
        size: u64,
        is_directory: c_int,
    ),
>;
pub type rats_file_progress_cb =
    Option<unsafe extern "C" fn(user: *mut c_void, progress: *const rats_file_progress_t)>;
pub type rats_file_complete_cb = Option<
    unsafe extern "C" fn(
        user: *mut c_void,
        peer_id: *const c_char,
        transfer_id: u64,
        success: c_int,
        path: *const c_char,
    ),
>;

// ─── Functions ──────────────────────────────────────────────────────────────

extern "C" {
    pub fn rats_error_str(err: rats_error_t) -> *const c_char;
    pub fn rats_last_error_message() -> *const c_char;
    pub fn rats_close_reason_str(reason: rats_close_reason_t) -> *const c_char;

    // Configuration and lifecycle
    pub fn rats_create(config: *const rats_config_t) -> rats_t;
    pub fn rats_destroy(node: rats_t);
    pub fn rats_start(node: rats_t) -> rats_error_t;
    pub fn rats_stop(node: rats_t);

    // This node
    pub fn rats_local_id(node: rats_t) -> *const c_char;
    pub fn rats_protocol(node: rats_t) -> *const c_char;
    pub fn rats_listen_port(node: rats_t) -> u16;
    pub fn rats_transports(node: rats_t) -> u32;
    pub fn rats_nat_mapping(node: rats_t) -> rats_nat_mapping_t;
    pub fn rats_observed_addresses(node: rats_t, count: *mut usize) -> *mut *mut c_char;

    // Peers
    pub fn rats_connect(node: rats_t, host: *const c_char, port: u16) -> rats_error_t;
    pub fn rats_disconnect(node: rats_t, peer_id: *const c_char) -> rats_error_t;
    pub fn rats_peer_count(node: rats_t) -> usize;
    pub fn rats_peer_ids(node: rats_t, count: *mut usize) -> *mut *mut c_char;
    pub fn rats_peer_info(
        node: rats_t,
        peer_id: *const c_char,
        out: *mut rats_peer_info_t,
    ) -> rats_error_t;
    pub fn rats_set_max_peers(node: rats_t, max_peers: usize);
    pub fn rats_max_peers(node: rats_t) -> usize;

    // Messaging
    pub fn rats_send(
        node: rats_t,
        peer_id: *const c_char,
        channel: *const c_char,
        data: *const c_void,
        len: usize,
        lifetime_ms: u32,
    ) -> rats_error_t;
    pub fn rats_broadcast(
        node: rats_t,
        channel: *const c_char,
        data: *const c_void,
        len: usize,
        lifetime_ms: u32,
    ) -> rats_error_t;
    pub fn rats_peer_writable(node: rats_t, peer_id: *const c_char) -> c_int;
    pub fn rats_path_stats(
        node: rats_t,
        peer_id: *const c_char,
        out: *mut rats_path_stats_t,
    ) -> rats_error_t;

    // Callbacks
    pub fn rats_on_peer_connected(node: rats_t, cb: rats_peer_cb, user: *mut c_void)
        -> rats_error_t;
    pub fn rats_on_peer_disconnected(
        node: rats_t,
        cb: rats_disconnect_cb,
        user: *mut c_void,
    ) -> rats_error_t;
    pub fn rats_on_dial_failed(node: rats_t, cb: rats_dial_failed_cb, user: *mut c_void)
        -> rats_error_t;
    pub fn rats_on_peer_writable(node: rats_t, cb: rats_peer_cb, user: *mut c_void)
        -> rats_error_t;
    pub fn rats_on_peer_path(node: rats_t, cb: rats_path_cb, user: *mut c_void) -> rats_error_t;
    pub fn rats_on(
        node: rats_t,
        channel: *const c_char,
        cb: rats_message_cb,
        user: *mut c_void,
    ) -> rats_error_t;

    // Discovery
    pub fn rats_enable_dht(node: rats_t, dht_port: u16, discovery_key: *const c_char)
        -> rats_error_t;
    pub fn rats_dht_set_keys(node: rats_t, keys: *const *const c_char, count: usize)
        -> rats_error_t;
    pub fn rats_enable_mdns(node: rats_t) -> rats_error_t;
    pub fn rats_enable_peer_exchange(node: rats_t) -> rats_error_t;

    // NAT traversal
    pub fn rats_enable_port_mapping(node: rats_t, upnp: c_int, natpmp: c_int) -> rats_error_t;
    pub fn rats_enable_hole_punch(node: rats_t, serve_rendezvous: c_int) -> rats_error_t;
    pub fn rats_punch_peer(node: rats_t, peer_id: *const c_char) -> rats_error_t;
    pub fn rats_enable_relay(node: rats_t, serve: c_int) -> rats_error_t;
    pub fn rats_connect_via_relay(node: rats_t, peer_id: *const c_char) -> rats_error_t;

    // Pub/sub
    pub fn rats_enable_pubsub(node: rats_t) -> rats_error_t;
    pub fn rats_subscribe(
        node: rats_t,
        topic: *const c_char,
        cb: rats_topic_cb,
        user: *mut c_void,
    ) -> rats_error_t;
    pub fn rats_unsubscribe(node: rats_t, topic: *const c_char) -> rats_error_t;
    pub fn rats_publish(
        node: rats_t,
        topic: *const c_char,
        data: *const c_void,
        len: usize,
    ) -> rats_error_t;

    // JSON messaging
    pub fn rats_enable_json(node: rats_t) -> rats_error_t;
    pub fn rats_on_json(
        node: rats_t,
        type_: *const c_char,
        cb: rats_json_cb,
        user: *mut c_void,
    ) -> rats_error_t;
    pub fn rats_once_json(
        node: rats_t,
        type_: *const c_char,
        cb: rats_json_cb,
        user: *mut c_void,
    ) -> rats_error_t;
    pub fn rats_off_json(node: rats_t, type_: *const c_char) -> rats_error_t;
    pub fn rats_send_json(
        node: rats_t,
        peer_id: *const c_char,
        type_: *const c_char,
        json: *const c_char,
    ) -> rats_error_t;
    pub fn rats_broadcast_json(node: rats_t, type_: *const c_char, json: *const c_char)
        -> rats_error_t;

    // File transfer
    pub fn rats_enable_file_transfer(node: rats_t, temp_dir: *const c_char) -> rats_error_t;
    pub fn rats_on_file_offer(node: rats_t, cb: rats_file_offer_cb, user: *mut c_void)
        -> rats_error_t;
    pub fn rats_on_file_progress(
        node: rats_t,
        cb: rats_file_progress_cb,
        user: *mut c_void,
    ) -> rats_error_t;
    pub fn rats_on_file_complete(
        node: rats_t,
        cb: rats_file_complete_cb,
        user: *mut c_void,
    ) -> rats_error_t;
    pub fn rats_send_file(
        node: rats_t,
        peer_id: *const c_char,
        path: *const c_char,
        transfer_id: *mut u64,
    ) -> rats_error_t;
    pub fn rats_send_directory(
        node: rats_t,
        peer_id: *const c_char,
        path: *const c_char,
        transfer_id: *mut u64,
    ) -> rats_error_t;
    pub fn rats_accept_file(
        node: rats_t,
        peer_id: *const c_char,
        transfer_id: u64,
        dest_path: *const c_char,
    ) -> rats_error_t;
    pub fn rats_reject_file(node: rats_t, peer_id: *const c_char, transfer_id: u64)
        -> rats_error_t;
    pub fn rats_cancel_file(node: rats_t, peer_id: *const c_char, transfer_id: u64)
        -> rats_error_t;
    pub fn rats_pause_file(node: rats_t, peer_id: *const c_char, transfer_id: u64)
        -> rats_error_t;
    pub fn rats_resume_file(node: rats_t, peer_id: *const c_char, transfer_id: u64)
        -> rats_error_t;

    // Ping
    pub fn rats_enable_ping(node: rats_t) -> rats_error_t;
    pub fn rats_peer_rtt_ms(node: rats_t, peer_id: *const c_char) -> i64;

    // Reconnection
    pub fn rats_enable_reconnect(node: rats_t) -> rats_error_t;
    pub fn rats_add_reconnect(node: rats_t, host: *const c_char, port: u16) -> rats_error_t;
    pub fn rats_remove_reconnect(node: rats_t, host: *const c_char, port: u16) -> rats_error_t;
    pub fn rats_enable_reconnect_lost(node: rats_t, lost_for_ms: u32) -> rats_error_t;

    // BitTorrent (RATS_ERR_NOT_ENABLED without the `bittorrent` feature)
    pub fn rats_enable_bittorrent(node: rats_t, config: *const rats_bt_config_t) -> rats_error_t;
    pub fn rats_bt_add_magnet(
        node: rats_t,
        magnet_uri: *const c_char,
        save_path: *const c_char,
    ) -> rats_error_t;
    pub fn rats_bt_add_torrent_file(
        node: rats_t,
        torrent_path: *const c_char,
        save_path: *const c_char,
    ) -> rats_error_t;
    pub fn rats_bt_remove_torrent(node: rats_t, info_hash_hex: *const c_char) -> rats_error_t;

    // Process-wide
    pub fn rats_set_log_level(level: rats_log_level_t);
    pub fn rats_set_log_file(path: *const c_char);
    pub fn rats_set_log_callback(cb: rats_log_cb, user: *mut c_void) -> rats_error_t;
    pub fn rats_version_string() -> *const c_char;
    pub fn rats_version(major: *mut c_int, minor: *mut c_int, patch: *mut c_int, build: *mut c_int);
    pub fn rats_git_describe() -> *const c_char;
    pub fn rats_abi() -> u32;
    pub fn rats_strings_free(strings: *mut *mut c_char, count: usize);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    extern "C" {
        static rats_sys_layout: [usize; 0];
        static rats_sys_layout_len: usize;
    }

    /// Must list the same entries, in the same order, as layout.c.
    fn rust_layout() -> [usize; 59] {
        macro_rules! o {
            ($t:ty, $f:ident) => {
                offset_of!($t, $f)
            };
        }
        [
            size_of::<rats_config_t>(),
            o!(rats_config_t, protocol),
            o!(rats_config_t, data_dir),
            o!(rats_config_t, security),
            o!(rats_config_t, listen_port),
            o!(rats_config_t, bind_address),
            o!(rats_config_t, dial_only),
            o!(rats_config_t, max_peers),
            o!(rats_config_t, transports),
            o!(rats_config_t, preferred_transport),
            o!(rats_config_t, transport_fallback_ms),
            o!(rats_config_t, send_queue_limit),
            o!(rats_config_t, path_sample_ms),
            o!(rats_config_t, congestion_control),
            o!(rats_config_t, udp_receive_window),
            o!(rats_config_t, udp_receive_budget),
            o!(rats_config_t, disable_udp_offload),
            o!(rats_config_t, udp_idle_timeout_ms),
            o!(rats_config_t, reactor_threads),
            o!(rats_config_t, disable_network_monitor),
            size_of::<rats_peer_info_t>(),
            o!(rats_peer_info_t, transport),
            o!(rats_peer_info_t, transports),
            o!(rats_peer_info_t, direction),
            o!(rats_peer_info_t, address),
            size_of::<rats_path_stats_t>(),
            o!(rats_path_stats_t, bandwidth_bps),
            o!(rats_path_stats_t, app_limited),
            o!(rats_path_stats_t, pacing_bps),
            o!(rats_path_stats_t, srtt_us),
            o!(rats_path_stats_t, min_rtt_us),
            o!(rats_path_stats_t, queued_bytes),
            o!(rats_path_stats_t, bytes_in_flight),
            o!(rats_path_stats_t, loss),
            o!(rats_path_stats_t, bytes_delivered),
            o!(rats_path_stats_t, bytes_lost),
            o!(rats_path_stats_t, live_sent),
            o!(rats_path_stats_t, live_expired),
            o!(rats_path_stats_t, live_repair_bytes),
            size_of::<rats_file_progress_t>(),
            o!(rats_file_progress_t, transfer_id),
            o!(rats_file_progress_t, peer_id),
            o!(rats_file_progress_t, direction),
            o!(rats_file_progress_t, status),
            o!(rats_file_progress_t, bytes_transferred),
            o!(rats_file_progress_t, total_bytes),
            o!(rats_file_progress_t, files_completed),
            o!(rats_file_progress_t, total_files),
            o!(rats_file_progress_t, rate_bytes_per_sec),
            size_of::<rats_bt_config_t>(),
            o!(rats_bt_config_t, listen_port),
            o!(rats_bt_config_t, download_path),
            o!(rats_bt_config_t, outgoing_encryption),
            o!(rats_bt_config_t, incoming_encryption),
            o!(rats_bt_config_t, disable_outgoing_utp),
            o!(rats_bt_config_t, disable_incoming_utp),
            size_of::<rats_error_t>(),
            size_of::<rats_close_reason_t>(),
            // Sentinel so a missing entry on either side shows as a length
            // mismatch rather than as a shifted comparison.
            usize::MAX,
        ]
    }

    #[test]
    fn struct_layout_matches_c() {
        let rust = rust_layout();
        let c = unsafe {
            core::slice::from_raw_parts(rats_sys_layout.as_ptr(), rats_sys_layout_len)
        };
        assert_eq!(c.len(), rust.len() - 1, "layout.c and the Rust table list different entries");
        for (i, (c, r)) in c.iter().zip(rust.iter()).enumerate() {
            assert_eq!(c, r, "layout entry {i} differs between C and Rust");
        }
    }

    #[test]
    fn links_and_reports_a_version() {
        let version = unsafe { core::ffi::CStr::from_ptr(rats_version_string()) };
        assert!(!version.to_bytes().is_empty());
        assert_eq!(unsafe { rats_abi() } >> 16, {
            let mut major = 0;
            unsafe { rats_version(&mut major, core::ptr::null_mut(), core::ptr::null_mut(), core::ptr::null_mut()) };
            major as u32
        });
    }
}
