use std::any::Any;
use std::collections::HashMap;
use std::ffi::{c_void, CStr, CString};
use std::fmt;
use std::mem::ManuallyDrop;
use std::net::SocketAddr;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::Duration;

use librats_sys as sys;

use crate::ffi::{inside_handler, lock, millis, take_strings, with_cstr};
use crate::handlers::{self, Ctx, Fanout, JsonSlot, MessageFn, TopicSlot};
use crate::{CloseReason, Config, Error, NatMapping, PathStats, PeerId, PeerInfo, Result, Transports};

/// One librats node: an identity, its listening sockets, and its connections
/// to peers.
///
/// Create it, enable subsystems and register handlers, then [`start`]. Every
/// method takes `&self` and may be called from any thread; share a node
/// between threads with an `Arc`.
///
/// **Handlers** run on the library's I/O threads, one event at a time per
/// thread. Keep them short and never block in them: a slow handler delays
/// every peer on that thread. To do real work, send the event to a thread or
/// an async task of your own. A handler that panics loses that one event; the
/// panic does not unwind into the library.
///
/// **Lifetime.** Dropping the node stops it and closes its connections. A
/// handler that captures an `Arc<Node>` keeps the node alive for good (the node
/// owns the handler), so capture a [`Weak`](std::sync::Weak) instead. If the
/// last reference goes away inside one of the node's own handlers, the node is
/// torn down on another thread, because stopping joins the thread the handler
/// runs on.
///
/// [`start`]: Node::start
pub struct Node {
    raw: NonNull<sys::rats_node>,
    local_id: PeerId,
    protocol: String,
    running: AtomicBool,
    /// Serialises start/stop with everything that is allowed only before
    /// start: the C ABI keeps that state in a plain flag.
    lifecycle: Mutex<()>,
    registry: ManuallyDrop<Registry>,
}

// SAFETY: every rats_* call is safe from any thread; the calls that are not
// safe *concurrently* with start/stop (enabling, node-level registration) are
// serialised by `lifecycle`.
unsafe impl Send for Node {}
unsafe impl Sync for Node {}

/// Everything a callback can reach through its `user` pointer. Freed only after
/// `rats_destroy()` has returned.
#[derive(Default)]
struct Registry {
    owned: Mutex<Vec<Box<dyn Any + Send + Sync>>>,
    channels: Mutex<HashMap<String, Box<Fanout<MessageFn>>>>,
    topics: Mutex<HashMap<String, Box<TopicSlot>>>,
    json: Mutex<HashMap<String, Box<JsonSlot>>>,
}

impl Node {
    /// Create a node. No socket is opened until [`start`](Node::start).
    ///
    /// Fails with [`Error::Create`] for a configuration the library refuses
    /// (no transport, or the preferred one turned off), or when the identity
    /// in `data_dir` cannot be loaded or created.
    pub fn new(config: &Config) -> Result<Node> {
        let raw = config.with_c(|c| unsafe { sys::rats_create(c) })?;
        let raw = NonNull::new(raw).ok_or(Error::Create)?;
        let Some(local_id) = (unsafe { PeerId::from_c(sys::rats_local_id(raw.as_ptr())) }) else {
            unsafe { sys::rats_destroy(raw.as_ptr()) };
            return Err(Error::Internal);
        };
        let protocol = unsafe { CStr::from_ptr(sys::rats_protocol(raw.as_ptr())) }
            .to_string_lossy()
            .into_owned();
        Ok(Node {
            raw,
            local_id,
            protocol,
            running: AtomicBool::new(false),
            lifecycle: Mutex::new(()),
            registry: ManuallyDrop::new(Registry::default()),
        })
    }

    pub(crate) fn raw(&self) -> sys::rats_t {
        self.raw.as_ptr()
    }

    /// The node's identity for `in_handler`: the `rats_t` address.
    pub(crate) fn id(&self) -> usize {
        self.raw.as_ptr() as usize
    }

    /// Hold off start/stop while doing something allowed only before start.
    ///
    /// Inside one of this node's handlers the lock is only tried: whoever holds
    /// it may be stopping the node, which waits for this very handler. A
    /// handler runs on a started node anyway.
    pub(crate) fn lifecycle(&self) -> Result<MutexGuard<'_, ()>> {
        if !inside_handler(self.id()) {
            return Ok(lock(&self.lifecycle));
        }
        match self.lifecycle.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(e)) => Ok(e.into_inner()),
            Err(TryLockError::WouldBlock) => Err(Error::AlreadyStarted),
        }
    }

    /// Register one closure with the C ABI; the node owns it from then on.
    pub(crate) fn register<F: Send + Sync + 'static>(
        &self,
        f: F,
        install: impl FnOnce(sys::rats_t, *mut c_void) -> sys::rats_error_t,
    ) -> Result<()> {
        let _lifecycle = self.lifecycle()?;
        let ctx = Box::new(Ctx { node: self.id(), f });
        let user = &*ctx as *const Ctx<F> as *mut c_void;
        Error::check(install(self.raw(), user))?;
        lock(&self.registry.owned).push(ctx);
        Ok(())
    }

    // ─── Lifecycle ──────────────────────────────────────────────────────────

    /// Open the sockets and start the I/O threads and every enabled subsystem.
    ///
    /// [`Error::AlreadyStarted`], or [`Error::Bind`] when no socket can be
    /// opened. A stopped node can be started again; its subsystems and
    /// handlers carry over.
    pub fn start(&self) -> Result<()> {
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_start(self.raw()) })?;
        self.running.store(true, Ordering::Release);
        Ok(())
    }

    /// Close every connection and stop. Does nothing on a stopped node.
    ///
    /// [`Error::InsideHandler`] from inside one of this node's own handlers:
    /// stopping joins the thread that handler runs on. Stop it from another
    /// thread.
    pub fn stop(&self) -> Result<()> {
        if inside_handler(self.id()) {
            return Err(Error::InsideHandler);
        }
        let _lifecycle = lock(&self.lifecycle);
        unsafe { sys::rats_stop(self.raw()) };
        self.running.store(false, Ordering::Release);
        Ok(())
    }

    /// Whether [`start`](Node::start) succeeded and [`stop`](Node::stop) has
    /// not been called since.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    // ─── This node ──────────────────────────────────────────────────────────

    /// This node's identity, which peers see.
    pub fn local_id(&self) -> PeerId {
        self.local_id
    }

    /// The protocol bound into the handshake.
    pub fn protocol(&self) -> &str {
        &self.protocol
    }

    /// The port both transports listen on (the real one when 0 was asked for);
    /// `None` before start or when dial-only.
    pub fn listen_port(&self) -> Option<u16> {
        // The C ABI keeps reporting the old port after a stop.
        if !self.is_running() {
            return None;
        }
        match unsafe { sys::rats_listen_port(self.raw()) } {
            0 => None,
            port => Some(port),
        }
    }

    /// The transports actually running. Can be narrower than configured: a UDP
    /// socket that cannot be bound leaves the node TCP-only rather than failing
    /// to start. Empty when not running.
    pub fn transports(&self) -> Transports {
        Transports::from_bits(unsafe { sys::rats_transports(self.raw()) })
    }

    /// What the mesh has shown about this node's NAT, from where UDP peers
    /// report seeing its socket.
    pub fn nat_mapping(&self) -> NatMapping {
        NatMapping::from_c(unsafe { sys::rats_nat_mapping(self.raw()) })
    }

    /// This node's own addresses as peers report seeing it, with the listen
    /// port.
    pub fn observed_addresses(&self) -> Vec<SocketAddr> {
        take_strings(
            |count| unsafe { sys::rats_observed_addresses(self.raw(), count) },
            |s| s.to_str().ok()?.parse().ok(),
        )
    }

    // ─── Peers ──────────────────────────────────────────────────────────────

    /// Dial `host:port`; `host` is an address or a host name. Returns at once:
    /// success arrives at [`on_peer_connected`](Node::on_peer_connected), a
    /// failure at [`on_dial_failed`](Node::on_dial_failed) (for a numeric
    /// address).
    pub fn connect(&self, host: &str, port: u16) -> Result<()> {
        with_cstr(host, |h| Error::check(unsafe { sys::rats_connect(self.raw(), h, port) }))?
    }

    /// Close the connection to a peer.
    pub fn disconnect(&self, peer: PeerId) -> Result<()> {
        Error::check(unsafe { sys::rats_disconnect(self.raw(), peer.to_c().as_ptr()) })
    }

    pub fn peer_count(&self) -> usize {
        unsafe { sys::rats_peer_count(self.raw()) }
    }

    /// The connected peers.
    pub fn peers(&self) -> Vec<PeerId> {
        take_strings(
            |count| unsafe { sys::rats_peer_ids(self.raw(), count) },
            |s| unsafe { PeerId::from_c(s.as_ptr()) },
        )
    }

    /// How a connected peer is reached. [`Error::NoSuchPeer`] if it is not
    /// connected.
    pub fn peer_info(&self, peer: PeerId) -> Result<PeerInfo> {
        let mut out = std::mem::MaybeUninit::<sys::rats_peer_info_t>::zeroed();
        Error::check(unsafe { sys::rats_peer_info(self.raw(), peer.to_c().as_ptr(), out.as_mut_ptr()) })?;
        Ok(PeerInfo::from_c(unsafe { out.assume_init_ref() }))
    }

    /// Cap on established peers, 0 for none. Can change while running.
    pub fn set_max_peers(&self, max_peers: usize) {
        unsafe { sys::rats_set_max_peers(self.raw(), max_peers) }
    }

    pub fn max_peers(&self) -> usize {
        unsafe { sys::rats_max_peers(self.raw()) }
    }

    // ─── Messaging ──────────────────────────────────────────────────────────

    /// Queue bytes for one peer on a named channel. Reliable and in order with
    /// everything else this node sends to the peer. `Ok` means queued, not
    /// delivered.
    ///
    /// The bytes are copied before this returns. When sending in bulk, ask
    /// [`is_writable`](Node::is_writable) after each send: `false` is the only
    /// warning before the peer is dropped as a slow consumer.
    pub fn send(&self, peer: PeerId, channel: &str, data: &[u8]) -> Result<()> {
        self.send_with(peer, channel, data, 0)
    }

    /// Send a live message: worth delivering only within `lifetime` of this
    /// call. It is repaired while it can still arrive in time, dropped whole
    /// once it cannot, never delivered partly or twice, and ordered with
    /// nothing. Made for audio and video frames; the receiver needs nothing
    /// special.
    ///
    /// `lifetime` is capped at 30 s; `data` may be at most 4 MiB.
    pub fn send_live(&self, peer: PeerId, channel: &str, data: &[u8], lifetime: Duration) -> Result<()> {
        self.send_with(peer, channel, data, millis(lifetime).max(1))
    }

    fn send_with(&self, peer: PeerId, channel: &str, data: &[u8], lifetime_ms: u32) -> Result<()> {
        let peer = peer.to_c();
        with_cstr(channel, |ch| {
            Error::check(unsafe {
                sys::rats_send(self.raw(), peer.as_ptr(), ch, data.as_ptr().cast(), data.len(), lifetime_ms)
            })
        })?
    }

    /// [`send`](Node::send) to every connected peer.
    pub fn broadcast(&self, channel: &str, data: &[u8]) -> Result<()> {
        self.broadcast_with(channel, data, 0)
    }

    /// [`send_live`](Node::send_live) to every connected peer.
    pub fn broadcast_live(&self, channel: &str, data: &[u8], lifetime: Duration) -> Result<()> {
        self.broadcast_with(channel, data, millis(lifetime).max(1))
    }

    fn broadcast_with(&self, channel: &str, data: &[u8], lifetime_ms: u32) -> Result<()> {
        with_cstr(channel, |ch| {
            Error::check(unsafe {
                sys::rats_broadcast(self.raw(), ch, data.as_ptr().cast(), data.len(), lifetime_ms)
            })
        })?
    }

    /// Whether the peer's send queue has room. `false` means stop: what was
    /// sent is queued, but keep adding and the peer is dropped with
    /// [`CloseReason::SlowConsumer`]. Resume on
    /// [`on_peer_writable`](Node::on_peer_writable). Also `false` when the peer
    /// is not connected. Exact right after a send.
    pub fn is_writable(&self, peer: PeerId) -> bool {
        unsafe { sys::rats_peer_writable(self.raw(), peer.to_c().as_ptr()) != 0 }
    }

    /// The latest path sample for a peer. [`Error::NoSuchPeer`] when the peer
    /// is not connected or nothing was sampled yet: sampling runs only with
    /// [`Config::path_sample_interval`] set or an
    /// [`on_peer_path`](Node::on_peer_path) handler registered.
    pub fn path_stats(&self, peer: PeerId) -> Result<PathStats> {
        let mut out = sys::rats_path_stats_t::default();
        Error::check(unsafe { sys::rats_path_stats(self.raw(), peer.to_c().as_ptr(), &mut out) })?;
        Ok(PathStats::from_c(&out))
    }

    // ─── Events (register before start) ─────────────────────────────────────

    /// A peer finished the handshake. Before start only; handlers add up.
    pub fn on_peer_connected<F>(&self, f: F) -> Result<()>
    where
        F: Fn(PeerId) + Send + Sync + 'static,
    {
        self.register(f, |raw, user| unsafe {
            sys::rats_on_peer_connected(raw, Some(handlers::peer::<F>), user)
        })
    }

    /// A peer connection ended, and why. Before start only.
    pub fn on_peer_disconnected<F>(&self, f: F) -> Result<()>
    where
        F: Fn(PeerId, CloseReason) + Send + Sync + 'static,
    {
        self.register(f, |raw, user| unsafe {
            sys::rats_on_peer_disconnected(raw, Some(handlers::disconnected::<F>), user)
        })
    }

    /// A dial to a numeric address failed over every transport tried, whether
    /// [`connect`](Node::connect) or a discovery subsystem made it. A dial by
    /// host name is not reported. Before start only.
    pub fn on_dial_failed<F>(&self, f: F) -> Result<()>
    where
        F: Fn(SocketAddr) + Send + Sync + 'static,
    {
        self.register(f, |raw, user| unsafe {
            sys::rats_on_dial_failed(raw, Some(handlers::dial_failed::<F>), user)
        })
    }

    /// A peer whose send queue had filled has drained: sending can resume.
    /// Before start only.
    pub fn on_peer_writable<F>(&self, f: F) -> Result<()>
    where
        F: Fn(PeerId) + Send + Sync + 'static,
    {
        self.register(f, |raw, user| unsafe {
            sys::rats_on_peer_writable(raw, Some(handlers::peer::<F>), user)
        })
    }

    /// A path sample of every connected peer, every
    /// [`Config::path_sample_interval`] (100 ms by default). Registering one
    /// turns sampling on. Before start only.
    pub fn on_peer_path<F>(&self, f: F) -> Result<()>
    where
        F: Fn(PeerId, &PathStats) + Send + Sync + 'static,
    {
        self.register(f, |raw, user| unsafe {
            sys::rats_on_peer_path(raw, Some(handlers::path::<F>), user)
        })
    }

    /// Messages arriving on a named channel. The data is borrowed from the
    /// receive buffer for the duration of the call; copy what you keep.
    ///
    /// The *first* handler of a channel must be registered before start; more
    /// handlers for the same channel can be added at any time, and every one
    /// receives every message.
    pub fn on_message<F>(&self, channel: &str, f: F) -> Result<()>
    where
        F: Fn(PeerId, &[u8]) + Send + Sync + 'static,
    {
        let handler: Arc<MessageFn> = Arc::new(f);
        let mut channels = lock(&self.registry.channels);
        if let Some(fanout) = channels.get(channel) {
            fanout.add(handler);
            return Ok(());
        }
        let _lifecycle = self.lifecycle()?;
        let fanout = Box::new(Fanout::new(self.id()));
        fanout.add(handler);
        let user = &*fanout as *const Fanout<MessageFn> as *mut c_void;
        with_cstr(channel, |ch| {
            Error::check(unsafe { sys::rats_on(self.raw(), ch, Some(handlers::channel), user) })
        })??;
        channels.insert(channel.to_owned(), fanout);
        Ok(())
    }

    // ─── Registry access for subsystems.rs ──────────────────────────────────

    /// The topic's slot, created on first use. Slots are never removed while
    /// the node lives, so the reference stays valid for `&self`.
    pub(crate) fn topic_slot(&self, topic: &str) -> &TopicSlot {
        let mut topics = lock(&self.registry.topics);
        let slot: *const TopicSlot = &**topics
            .entry(topic.to_owned())
            .or_insert_with(|| Box::new(TopicSlot::new(self.id())));
        // SAFETY: the Box is owned by the registry until the node is dropped.
        unsafe { &*slot }
    }

    pub(crate) fn existing_topic_slot(&self, topic: &str) -> Option<&TopicSlot> {
        let topics = lock(&self.registry.topics);
        let slot: *const TopicSlot = &**topics.get(topic)?;
        Some(unsafe { &*slot })
    }

    /// The JSON type's slot, created on first use; never removed either.
    pub(crate) fn json_slot(&self, type_name: &str) -> Result<&JsonSlot> {
        let mut json = lock(&self.registry.json);
        if let Some(slot) = json.get(type_name) {
            let slot: *const JsonSlot = &**slot;
            return Ok(unsafe { &*slot });
        }
        let c = CString::new(type_name).map_err(|_| Error::InvalidArgument)?;
        let slot: *const JsonSlot =
            &**json.entry(type_name.to_owned()).or_insert(Box::new(JsonSlot::new(self.id(), c)));
        Ok(unsafe { &*slot })
    }

    pub(crate) fn existing_json_slot(&self, type_name: &str) -> Option<&JsonSlot> {
        let json = lock(&self.registry.json);
        let slot: *const JsonSlot = &**json.get(type_name)?;
        Some(unsafe { &*slot })
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        // SAFETY: `registry` is not touched again after this.
        let teardown = Teardown {
            raw: self.raw,
            registry: unsafe { ManuallyDrop::take(&mut self.registry) },
        };
        if !inside_handler(self.id()) {
            teardown.run();
            return;
        }
        // Dropped inside the node's own handler (the last `Arc` went away
        // there). rats_destroy() would refuse here, so do it from a new thread;
        // it waits for this handler to return. The registry goes with it: the
        // closure running right now belongs to it.
        let teardown = SendPtr(Box::into_raw(Box::new(teardown)));
        let spawned = std::thread::Builder::new()
            .name("librats-teardown".into())
            .spawn(move || unsafe { Box::from_raw(teardown.into_inner()) }.run());
        // If no thread can be started, leak the node: freeing its handlers
        // while it runs would be worse.
        drop(spawned);
    }
}

struct Teardown {
    raw: NonNull<sys::rats_node>,
    registry: Registry,
}

impl Teardown {
    fn run(self) {
        // Stops the node and joins its threads: no callback runs after this.
        unsafe { sys::rats_destroy(self.raw.as_ptr()) };
        drop(self.registry);
    }
}

struct SendPtr(*mut Teardown);
// SAFETY: the Teardown is moved to the new thread whole; nothing else touches it.
unsafe impl Send for SendPtr {}

impl SendPtr {
    fn into_inner(self) -> *mut Teardown {
        self.0
    }
}

impl fmt::Debug for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Node")
            .field("local_id", &self.local_id)
            .field("protocol", &self.protocol)
            .field("running", &self.is_running())
            .finish_non_exhaustive()
    }
}
