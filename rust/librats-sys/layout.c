/* Sizes and offsets of the rats.h structs, as the C compiler lays them out.
 * tests in src/lib.rs compare this table, entry by entry, with the Rust
 * declarations; keep the two lists in the same order. */

#include <stddef.h>
#include <librats/bindings/rats.h>

#define S(T)    sizeof(T)
#define O(T, f) offsetof(T, f)

const size_t rats_sys_layout[] = {
    S(rats_config_t),
    O(rats_config_t, protocol),
    O(rats_config_t, data_dir),
    O(rats_config_t, security),
    O(rats_config_t, listen_port),
    O(rats_config_t, bind_address),
    O(rats_config_t, dial_only),
    O(rats_config_t, max_peers),
    O(rats_config_t, transports),
    O(rats_config_t, preferred_transport),
    O(rats_config_t, transport_fallback_ms),
    O(rats_config_t, send_queue_limit),
    O(rats_config_t, path_sample_ms),
    O(rats_config_t, congestion_control),
    O(rats_config_t, udp_receive_window),
    O(rats_config_t, udp_receive_budget),
    O(rats_config_t, disable_udp_offload),
    O(rats_config_t, udp_idle_timeout_ms),
    O(rats_config_t, reactor_threads),
    O(rats_config_t, disable_network_monitor),

    S(rats_peer_info_t),
    O(rats_peer_info_t, transport),
    O(rats_peer_info_t, transports),
    O(rats_peer_info_t, direction),
    O(rats_peer_info_t, address),

    S(rats_path_stats_t),
    O(rats_path_stats_t, bandwidth_bps),
    O(rats_path_stats_t, app_limited),
    O(rats_path_stats_t, pacing_bps),
    O(rats_path_stats_t, srtt_us),
    O(rats_path_stats_t, min_rtt_us),
    O(rats_path_stats_t, queued_bytes),
    O(rats_path_stats_t, bytes_in_flight),
    O(rats_path_stats_t, loss),
    O(rats_path_stats_t, bytes_delivered),
    O(rats_path_stats_t, bytes_lost),
    O(rats_path_stats_t, live_sent),
    O(rats_path_stats_t, live_expired),
    O(rats_path_stats_t, live_repair_bytes),

    S(rats_file_progress_t),
    O(rats_file_progress_t, transfer_id),
    O(rats_file_progress_t, peer_id),
    O(rats_file_progress_t, direction),
    O(rats_file_progress_t, status),
    O(rats_file_progress_t, bytes_transferred),
    O(rats_file_progress_t, total_bytes),
    O(rats_file_progress_t, files_completed),
    O(rats_file_progress_t, total_files),
    O(rats_file_progress_t, rate_bytes_per_sec),

    S(rats_bt_config_t),
    O(rats_bt_config_t, listen_port),
    O(rats_bt_config_t, download_path),
    O(rats_bt_config_t, outgoing_encryption),
    O(rats_bt_config_t, incoming_encryption),
    O(rats_bt_config_t, disable_outgoing_utp),
    O(rats_bt_config_t, disable_incoming_utp),

    /* The enums are int-sized in C and in C++ (RATS_ENUM_BASE). */
    S(rats_error_t),
    S(rats_close_reason_t),
};

const size_t rats_sys_layout_len = sizeof rats_sys_layout / sizeof rats_sys_layout[0];
