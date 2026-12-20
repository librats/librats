//! How a C callback reaches a Rust closure.
//!
//! Every callback in the C ABI is a function pointer plus a `void* user`. The
//! function pointers here are trampolines, monomorphised per closure type, and
//! `user` points to a heap object the node owns until `rats_destroy()` has
//! returned. After that no callback can fire, so none can reach freed memory.
//!
//! Three kinds of registration:
//!
//! - **Node events** (connected, disconnected, ...): the C ABI keeps every
//!   handler, so each closure is registered on its own, as a [`Ctx`].
//! - **Channels** and **JSON types**: one C registration per name, with a
//!   [`Fanout`] that hands each event to every closure. It lets a closure be
//!   added while the node runs, which the C ABI refuses, and keeps the JSON
//!   subsystem from serialising a message again for every handler.
//! - **Topics**: one handler per topic, which a second subscribe replaces
//!   (a [`TopicSlot`]).
//!
//! A fan-out or a slot is never freed while its node lives, even when emptied,
//! because a callback may be on its way to it on another thread. Its closures,
//! though, are dropped as soon as they are removed; a call in flight holds its
//! own `Arc`.

use std::ffi::{c_char, c_int, c_void, CString};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use librats_sys as sys;

use crate::ffi::{in_handler, lock, shielded};
use crate::types::lossy;
use crate::{
    CloseReason, Direction, FileCompletion, FileOffer, FileProgress, FileStatus, PathStats, PeerId,
};

/// One closure registered with the C ABI, and the node it belongs to.
pub(crate) struct Ctx<F> {
    pub(crate) node: usize,
    pub(crate) f: F,
}

impl<F> Ctx<F> {
    /// # Safety
    /// `user` is the pointer a `Box<Ctx<F>>` the node still owns was registered
    /// with.
    unsafe fn from<'a>(user: *mut c_void) -> &'a Ctx<F> {
        &*(user as *const Ctx<F>)
    }

    fn run(&self, call: impl FnOnce(&F)) {
        in_handler(self.node, || shielded(|| call(&self.f)));
    }
}

/// `data`/`len` from the library as a slice, valid during the callback.
unsafe fn bytes<'a>(data: *const c_void, len: usize) -> &'a [u8] {
    if data.is_null() || len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(data.cast(), len)
    }
}

// ─── Node events ────────────────────────────────────────────────────────────

pub(crate) unsafe extern "C" fn peer<F: Fn(PeerId) + Send + Sync + 'static>(
    user: *mut c_void,
    peer_id: *const c_char,
) {
    let Some(peer) = PeerId::from_c(peer_id) else { return };
    Ctx::<F>::from(user).run(|f| f(peer));
}

pub(crate) unsafe extern "C" fn disconnected<F: Fn(PeerId, CloseReason) + Send + Sync + 'static>(
    user: *mut c_void,
    peer_id: *const c_char,
    reason: sys::rats_close_reason_t,
) {
    let Some(peer) = PeerId::from_c(peer_id) else { return };
    let reason = CloseReason::from_c(reason);
    Ctx::<F>::from(user).run(|f| f(peer, reason));
}

pub(crate) unsafe extern "C" fn dial_failed<F: Fn(SocketAddr) + Send + Sync + 'static>(
    user: *mut c_void,
    address: *const c_char,
) {
    // Always "ip:port" or "[ip]:port", from inet_ntop with no scope id.
    let Ok(address) = lossy(address).parse::<SocketAddr>() else { return };
    Ctx::<F>::from(user).run(|f| f(address));
}

pub(crate) unsafe extern "C" fn path<F: Fn(PeerId, &PathStats) + Send + Sync + 'static>(
    user: *mut c_void,
    peer_id: *const c_char,
    stats: *const sys::rats_path_stats_t,
) {
    let (Some(peer), Some(stats)) = (PeerId::from_c(peer_id), stats.as_ref()) else { return };
    let stats = PathStats::from_c(stats);
    Ctx::<F>::from(user).run(|f| f(peer, &stats));
}

// ─── File transfer ──────────────────────────────────────────────────────────

pub(crate) unsafe extern "C" fn file_offer<F: Fn(&FileOffer) + Send + Sync + 'static>(
    user: *mut c_void,
    peer_id: *const c_char,
    transfer_id: u64,
    name: *const c_char,
    size: u64,
    is_directory: c_int,
) {
    let Some(peer) = PeerId::from_c(peer_id) else { return };
    let offer = FileOffer {
        peer,
        transfer_id,
        name: lossy(name).into_owned(),
        size,
        is_directory: is_directory != 0,
    };
    Ctx::<F>::from(user).run(|f| f(&offer));
}

pub(crate) unsafe extern "C" fn file_progress<F: Fn(&FileProgress) + Send + Sync + 'static>(
    user: *mut c_void,
    progress: *const sys::rats_file_progress_t,
) {
    let Some(p) = progress.as_ref() else { return };
    let Some(peer) = PeerId::from_c(p.peer_id) else { return };
    let progress = FileProgress {
        peer,
        transfer_id: p.transfer_id,
        direction: Direction::from_c(p.direction),
        status: FileStatus::from_c(p.status),
        bytes_transferred: p.bytes_transferred,
        total_bytes: p.total_bytes,
        files_completed: p.files_completed,
        total_files: p.total_files,
        bytes_per_second: p.rate_bytes_per_sec,
    };
    Ctx::<F>::from(user).run(|f| f(&progress));
}

pub(crate) unsafe extern "C" fn file_complete<F: Fn(&FileCompletion) + Send + Sync + 'static>(
    user: *mut c_void,
    peer_id: *const c_char,
    transfer_id: u64,
    success: c_int,
    path: *const c_char,
) {
    let Some(peer) = PeerId::from_c(peer_id) else { return };
    let completion = FileCompletion {
        peer,
        transfer_id,
        success: success != 0,
        path: PathBuf::from(lossy(path).into_owned()),
    };
    Ctx::<F>::from(user).run(|f| f(&completion));
}

// ─── Channels: one C registration, many closures ────────────────────────────

pub(crate) type MessageFn = dyn Fn(PeerId, &[u8]) + Send + Sync;

pub(crate) struct Fanout<T: ?Sized> {
    node: usize,
    /// Replaced, never mutated in place, so a delivery copies one `Arc`.
    list: Mutex<Arc<[Arc<T>]>>,
}

impl<T: ?Sized> Fanout<T> {
    pub(crate) fn new(node: usize) -> Self {
        Fanout { node, list: Mutex::new(Arc::from(Vec::new())) }
    }

    pub(crate) fn add(&self, handler: Arc<T>) {
        let mut list = lock(&self.list);
        let mut next = list.to_vec();
        next.push(handler);
        *list = next.into();
    }

    fn snapshot(&self) -> Arc<[Arc<T>]> {
        lock(&self.list).clone()
    }
}

pub(crate) unsafe extern "C" fn channel(
    user: *mut c_void,
    peer_id: *const c_char,
    data: *const c_void,
    len: usize,
) {
    let fanout = &*(user as *const Fanout<MessageFn>);
    let Some(peer) = PeerId::from_c(peer_id) else { return };
    let data = bytes(data, len);
    let handlers = fanout.snapshot();
    in_handler(fanout.node, || {
        for h in handlers.iter() {
            shielded(|| h(peer, data));
        }
    });
}

// ─── Topics: one handler, replaceable ───────────────────────────────────────

pub(crate) struct TopicSlot {
    node: usize,
    /// Held across rats_subscribe()/rats_unsubscribe() as well, so the C
    /// registration and the closure always agree. PubSub never calls back while
    /// holding its own lock, so this cannot deadlock against a delivery.
    pub(crate) handler: Mutex<Option<Arc<MessageFn>>>,
}

impl TopicSlot {
    pub(crate) fn new(node: usize) -> Self {
        TopicSlot { node, handler: Mutex::new(None) }
    }
}

pub(crate) unsafe extern "C" fn topic(
    user: *mut c_void,
    peer_id: *const c_char,
    _topic: *const c_char,
    data: *const c_void,
    len: usize,
) {
    let slot = &*(user as *const TopicSlot);
    let Some(peer) = PeerId::from_c(peer_id) else { return };
    let Some(handler) = lock(&slot.handler).clone() else { return };
    let data = bytes(data, len);
    in_handler(slot.node, || shielded(|| handler(peer, data)));
}

// ─── JSON types: one C registration while any closure wants the type ────────

pub(crate) type JsonFn = dyn Fn(PeerId, &str) + Send + Sync;
pub(crate) type OnceJsonFn = Mutex<Option<Box<dyn FnOnce(PeerId, &str) + Send>>>;

#[derive(Clone)]
pub(crate) enum JsonHandler {
    Every(Arc<JsonFn>),
    Once(Arc<OnceJsonFn>),
}

impl JsonHandler {
    fn spent(&self) -> bool {
        matches!(self, JsonHandler::Once(cell) if lock(cell).is_none())
    }
}

pub(crate) struct JsonSlot {
    /// The `rats_t`, as an address: it doubles as the node's identity for
    /// `in_handler`.
    node: usize,
    pub(crate) type_name: CString,
    /// Held across rats_on_json()/rats_off_json(). MessageJson calls handlers
    /// outside its own lock, so this cannot deadlock against a delivery.
    pub(crate) state: Mutex<JsonState>,
}

pub(crate) struct JsonState {
    pub(crate) handlers: Arc<[JsonHandler]>,
    /// Whether the C side currently routes this type here.
    pub(crate) registered: bool,
}

impl JsonSlot {
    pub(crate) fn new(node: usize, type_name: CString) -> Self {
        JsonSlot {
            node,
            type_name,
            state: Mutex::new(JsonState { handlers: Arc::from(Vec::new()), registered: false }),
        }
    }

    /// Have the C side route this type here, if it does not already.
    pub(crate) fn register(&self, state: &mut JsonState) -> crate::Result<()> {
        if !state.registered {
            let user = self as *const JsonSlot as *mut c_void;
            crate::Error::check(unsafe {
                sys::rats_on_json(self.node as sys::rats_t, self.type_name.as_ptr(), Some(json), user)
            })?;
            state.registered = true;
        }
        Ok(())
    }
}

impl JsonState {
    pub(crate) fn push(&mut self, handler: JsonHandler) {
        let mut next = self.handlers.to_vec();
        next.push(handler);
        self.handlers = next.into();
    }
}

pub(crate) unsafe extern "C" fn json(user: *mut c_void, peer_id: *const c_char, json: *const c_char) {
    let slot = &*(user as *const JsonSlot);
    let Some(peer) = PeerId::from_c(peer_id) else { return };
    let text = lossy(json);
    let handlers = lock(&slot.state).handlers.clone();
    let mut fired_once = false;
    in_handler(slot.node, || {
        for h in handlers.iter() {
            match h {
                JsonHandler::Every(f) => shielded(|| f(peer, &text)),
                JsonHandler::Once(cell) => {
                    let taken = lock(cell).take();
                    if let Some(f) = taken {
                        fired_once = true;
                        shielded(|| f(peer, &text));
                    }
                }
            }
        }
    });
    if fired_once {
        let mut state = lock(&slot.state);
        let remaining: Vec<JsonHandler> =
            state.handlers.iter().filter(|h| !h.spent()).cloned().collect();
        state.handlers = remaining.into();
        if state.handlers.is_empty() {
            // rats_destroy() waits for this callback, so the node is alive.
            slot.unregister(&mut state);
        }
    }
}

impl JsonSlot {
    /// Stop the C side routing this type here, once nothing listens to it: it
    /// would otherwise parse and re-serialise every such message for nobody.
    pub(crate) fn unregister(&self, state: &mut JsonState) {
        if state.registered {
            unsafe { sys::rats_off_json(self.node as sys::rats_t, self.type_name.as_ptr()) };
            state.registered = false;
        }
    }
}
