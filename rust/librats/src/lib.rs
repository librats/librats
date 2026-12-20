//! Rust API for [librats](https://github.com/DEgITx/librats): encrypted
//! peer-to-peer networking with discovery, NAT traversal, pub/sub and file
//! transfer.
//!
//! ```no_run
//! use std::sync::Arc;
//! use librats::{Config, Node};
//!
//! # fn main() -> librats::Result<()> {
//! let node = Arc::new(Node::new(&Config {
//!     protocol: Some("myapp/1.0".into()),
//!     listen_port: 7000,
//!     ..Default::default()
//! })?);
//!
//! node.on_peer_connected(|peer| println!("connected: {peer}"))?;
//! let weak = Arc::downgrade(&node); // a handler must not own its node
//! node.on_message("chat", move |peer, data| {
//!     println!("{peer}: {}", String::from_utf8_lossy(data));
//!     if let Some(node) = weak.upgrade() {
//!         let _ = node.send(peer, "chat", b"got it");
//!     }
//! })?;
//!
//! node.start()?;
//! node.connect("192.168.1.42", 7000)?;
//! node.broadcast("chat", b"hello")?;
//! # Ok(())
//! # }
//! ```
//!
//! The order matters: create the node, enable subsystems and register
//! handlers, then [`Node::start`]. See [`Node`] for threading and lifetime.
//!
//! The crate builds the C++ core from the repository it sits in, with CMake;
//! see the README for what that needs.

mod config;
mod error;
mod ffi;
mod handlers;
mod log;
mod node;
mod peer_id;
mod subsystems;
mod types;

use std::ffi::CStr;
use std::path::Path;

pub use config::Config;
pub use error::{last_error_message, Error, Result};
pub use log::{set_log_callback, LogFn};
pub use node::Node;
pub use peer_id::{ParsePeerIdError, PeerId};
pub use types::*;

/// The raw C ABI, for what the safe API does not cover.
pub use librats_sys as sys;

/// Set the process-wide log threshold. The default is `Info`.
pub fn set_log_level(level: LogLevel) {
    unsafe { librats_sys::rats_set_log_level(level.to_c()) }
}

/// Also write the log to a file; `None` stops file logging.
pub fn set_log_file(path: Option<&Path>) -> Result<()> {
    let path = path.map(ffi::path_cstring).transpose()?;
    unsafe { librats_sys::rats_set_log_file(path.as_ref().map_or(std::ptr::null(), |p| p.as_ptr())) };
    Ok(())
}

/// The library version with its build number, e.g. `"3.0.6.884"`.
pub fn version() -> &'static str {
    // A static string inside the library.
    unsafe { CStr::from_ptr(librats_sys::rats_version_string()) }
        .to_str()
        .unwrap_or("")
}

/// `git describe` of the library build, e.g. `"v3.0.6-13-gb22354d"`.
pub fn git_describe() -> &'static str {
    unsafe { CStr::from_ptr(librats_sys::rats_git_describe()) }
        .to_str()
        .unwrap_or("")
}
