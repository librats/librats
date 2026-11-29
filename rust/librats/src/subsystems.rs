//! The opt-in subsystems. Each `enable_*` must come before [`Node::start`];
//! using one that was not enabled fails with [`Error::NotEnabled`].

use std::ffi::{c_void, CString};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use librats_sys as sys;

use crate::ffi::{lock, millis, path_cstring, with_cstr};
use crate::handlers::{self, JsonHandler, MessageFn, TopicSlot};
use crate::{Error, FileCompletion, FileOffer, FileProgress, Node, PeerId, Result, TransferId};

impl Node {
    // ─── Discovery ──────────────────────────────────────────────────────────

    /// Find peers through the mainline DHT: announce and search a key, and dial
    /// the peers found. `port` 0 is ephemeral. `discovery_key` `None` uses the
    /// protocol, so only nodes that could complete a handshake find each
    /// other.
    pub fn enable_dht(&self, port: u16, discovery_key: Option<&str>) -> Result<()> {
        let key = discovery_key.map(CString::new).transpose().map_err(|_| Error::InvalidArgument)?;
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe {
            sys::rats_enable_dht(self.raw(), port, key.as_ref().map_or(std::ptr::null(), |k| k.as_ptr()))
        })
    }

    /// The keys the DHT announces and searches from now on, replacing the
    /// discovery key or the keys set before. An empty list leaves the node
    /// unfindable over the DHT. Works before or after start. An empty key is
    /// [`Error::InvalidArgument`].
    pub fn set_dht_keys<I, S>(&self, keys: I) -> Result<()>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let keys = keys
            .into_iter()
            .map(|k| CString::new(k.as_ref()).map_err(|_| Error::InvalidArgument))
            .collect::<Result<Vec<_>>>()?;
        let pointers: Vec<_> = keys.iter().map(|k| k.as_ptr()).collect();
        Error::check(unsafe { sys::rats_dht_set_keys(self.raw(), pointers.as_ptr(), pointers.len()) })
    }

    /// Find peers on the local network with mDNS.
    pub fn enable_mdns(&self) -> Result<()> {
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_enable_mdns(self.raw()) })
    }

    /// Connected peers trade the addresses of peers they hold, so one contact
    /// is enough to find the rest of the mesh.
    pub fn enable_peer_exchange(&self) -> Result<()> {
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_enable_peer_exchange(self.raw()) })
    }

    // ─── NAT traversal ──────────────────────────────────────────────────────

    /// Ask the router to forward the listen port, over UPnP IGD and/or NAT-PMP
    /// (both run in parallel).
    pub fn enable_port_mapping(&self, upnp: bool, natpmp: bool) -> Result<()> {
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_enable_port_mapping(self.raw(), upnp.into(), natpmp.into()) })
    }

    /// UDP hole punching: reach a peer behind a NAT through a peer both sides
    /// share, which has the two dial each other at the same moment. Every node
    /// involved needs it. `serve_rendezvous` also passes other peers'
    /// rendezvous along, a few dozen bytes per punch; a mesh where nobody does
    /// cannot punch.
    pub fn enable_hole_punch(&self, serve_rendezvous: bool) -> Result<()> {
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_enable_hole_punch(self.raw(), serve_rendezvous.into()) })
    }

    /// Start punching to a peer; success arrives at
    /// [`on_peer_connected`](Node::on_peer_connected). [`Error::Declined`]:
    /// already connected, already punching, or no external endpoint of our
    /// own known yet (that takes at least one UDP peer).
    pub fn punch(&self, peer: PeerId) -> Result<()> {
        Error::check(unsafe { sys::rats_punch_peer(self.raw(), peer.to_c().as_ptr()) })
    }

    /// Relaying: reach a peer nothing else can, through a node both ends are
    /// connected to. Encryption stays end to end. `serve` also carries other
    /// peers' connections, at the cost of their bandwidth (each circuit is
    /// capped by bytes, time and count). With hole punching enabled too, a
    /// punch that cannot work falls back to a relay, and a relayed peer is
    /// upgraded to a direct connection when a punch later succeeds.
    pub fn enable_relay(&self, serve: bool) -> Result<()> {
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_enable_relay(self.raw(), serve.into()) })
    }

    /// Start a relayed connection to a peer; success arrives at
    /// [`on_peer_connected`](Node::on_peer_connected). [`Error::Declined`]:
    /// already connected, already trying or cooling down, or no connected
    /// peer could carry it.
    pub fn connect_via_relay(&self, peer: PeerId) -> Result<()> {
        Error::check(unsafe { sys::rats_connect_via_relay(self.raw(), peer.to_c().as_ptr()) })
    }

    // ─── Pub/sub (GossipSub) ────────────────────────────────────────────────

    /// Topic-based publish/subscribe over GossipSub. Delivery is best-effort
    /// and unordered.
    pub fn enable_pubsub(&self) -> Result<()> {
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_enable_pubsub(self.raw()) })
    }

    /// Receive a topic's messages. One handler per topic: subscribing again
    /// replaces it. Works before or after start.
    ///
    /// A subscribed publisher hears its own messages, with its own id as the
    /// sender. A new subscription is announced asynchronously, so a publish
    /// right after it may reach nobody yet.
    pub fn subscribe<F>(&self, topic: &str, f: F) -> Result<()>
    where
        F: Fn(PeerId, &[u8]) + Send + Sync + 'static,
    {
        let slot = self.topic_slot(topic);
        let mut handler = lock(&slot.handler);
        let user = slot as *const TopicSlot as *mut c_void;
        with_cstr(topic, |t| {
            Error::check(unsafe { sys::rats_subscribe(self.raw(), t, Some(handlers::topic), user) })
        })??;
        let previous = handler.replace(Arc::new(f) as Arc<MessageFn>);
        drop(handler);
        drop(previous); // outside the lock: its Drop may call back into the node
        Ok(())
    }

    /// Stop receiving a topic.
    pub fn unsubscribe(&self, topic: &str) -> Result<()> {
        let unsubscribe = || {
            with_cstr(topic, |t| Error::check(unsafe { sys::rats_unsubscribe(self.raw(), t) }))?
        };
        let Some(slot) = self.existing_topic_slot(topic) else { return unsubscribe() };
        let mut handler = lock(&slot.handler);
        unsubscribe()?;
        let previous = handler.take();
        drop(handler);
        drop(previous);
        Ok(())
    }

    /// Publish to every subscriber of the topic.
    pub fn publish(&self, topic: &str, data: &[u8]) -> Result<()> {
        with_cstr(topic, |t| {
            Error::check(unsafe { sys::rats_publish(self.raw(), t, data.as_ptr().cast(), data.len()) })
        })?
    }

    // ─── JSON messages ──────────────────────────────────────────────────────

    /// Typed messages carrying a JSON document. The library checks that what
    /// is sent is valid JSON; serialise with the library of your choice (for
    /// example `serde_json::to_string`).
    pub fn enable_json(&self) -> Result<()> {
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_enable_json(self.raw()) })
    }

    /// Receive JSON messages of `type_name`, as compact JSON text. Handlers add
    /// up, and may be added or removed while running.
    pub fn on_json<F>(&self, type_name: &str, f: F) -> Result<()>
    where
        F: Fn(PeerId, &str) + Send + Sync + 'static,
    {
        self.add_json(type_name, JsonHandler::Every(Arc::new(f)))
    }

    /// Like [`on_json`](Node::on_json), for the next message of the type only.
    pub fn once_json<F>(&self, type_name: &str, f: F) -> Result<()>
    where
        F: FnOnce(PeerId, &str) + Send + 'static,
    {
        self.add_json(type_name, JsonHandler::Once(Arc::new(Mutex::new(Some(Box::new(f))))))
    }

    fn add_json(&self, type_name: &str, handler: JsonHandler) -> Result<()> {
        let slot = self.json_slot(type_name)?;
        let mut state = lock(&slot.state);
        slot.register(&mut state)?;
        state.push(handler);
        Ok(())
    }

    /// Remove every handler of `type_name`.
    pub fn off_json(&self, type_name: &str) -> Result<()> {
        let Some(slot) = self.existing_json_slot(type_name) else {
            return with_cstr(type_name, |t| Error::check(unsafe { sys::rats_off_json(self.raw(), t) }))?;
        };
        let mut state = lock(&slot.state);
        let removed = std::mem::replace(&mut state.handlers, Arc::from(Vec::new()));
        slot.unregister(&mut state);
        drop(state);
        drop(removed);
        Ok(())
    }

    /// Send a JSON document to one peer. `json` must be valid JSON text, else
    /// [`Error::InvalidArgument`].
    pub fn send_json(&self, peer: PeerId, type_name: &str, json: &str) -> Result<()> {
        let json = CString::new(json).map_err(|_| Error::InvalidArgument)?;
        let peer = peer.to_c();
        with_cstr(type_name, |t| {
            Error::check(unsafe { sys::rats_send_json(self.raw(), peer.as_ptr(), t, json.as_ptr()) })
        })?
    }

    /// [`send_json`](Node::send_json) to every connected peer.
    pub fn broadcast_json(&self, type_name: &str, json: &str) -> Result<()> {
        let json = CString::new(json).map_err(|_| Error::InvalidArgument)?;
        with_cstr(type_name, |t| {
            Error::check(unsafe { sys::rats_broadcast_json(self.raw(), t, json.as_ptr()) })
        })?
    }

    // ─── File transfer ──────────────────────────────────────────────────────

    /// Push-style file and directory transfer: the sender offers, the receiver
    /// accepts. `temp_dir` holds partial downloads.
    pub fn enable_file_transfer(&self, temp_dir: impl AsRef<Path>) -> Result<()> {
        let temp_dir = path_cstring(temp_dir.as_ref())?;
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_enable_file_transfer(self.raw(), temp_dir.as_ptr()) })
    }

    /// An offer arrived. Answer it with [`accept_file`](Node::accept_file) or
    /// [`reject_file`](Node::reject_file); this handler may do so directly.
    /// One handler; before start only.
    pub fn on_file_offer<F>(&self, f: F) -> Result<()>
    where
        F: Fn(&FileOffer) + Send + Sync + 'static,
    {
        self.register(f, |raw, user| unsafe {
            sys::rats_on_file_offer(raw, Some(handlers::file_offer::<F>), user)
        })
    }

    /// Progress of transfers in either direction. One handler; before start
    /// only.
    pub fn on_file_progress<F>(&self, f: F) -> Result<()>
    where
        F: Fn(&FileProgress) + Send + Sync + 'static,
    {
        self.register(f, |raw, user| unsafe {
            sys::rats_on_file_progress(raw, Some(handlers::file_progress::<F>), user)
        })
    }

    /// A transfer finished, in either direction. One handler; before start
    /// only.
    pub fn on_file_complete<F>(&self, f: F) -> Result<()>
    where
        F: Fn(&FileCompletion) + Send + Sync + 'static,
    {
        self.register(f, |raw, user| unsafe {
            sys::rats_on_file_complete(raw, Some(handlers::file_complete::<F>), user)
        })
    }

    /// Offer a file to a connected peer. The id says only that the file could
    /// be read; watch [`on_file_complete`](Node::on_file_complete) for the
    /// outcome. [`Error::NotFound`] if the path cannot be read.
    pub fn send_file(&self, peer: PeerId, path: impl AsRef<Path>) -> Result<TransferId> {
        let path = path_cstring(path.as_ref())?;
        let mut id = 0;
        Error::check(unsafe { sys::rats_send_file(self.raw(), peer.to_c().as_ptr(), path.as_ptr(), &mut id) })?;
        Ok(id)
    }

    /// Offer a directory tree to a connected peer.
    pub fn send_directory(&self, peer: PeerId, path: impl AsRef<Path>) -> Result<TransferId> {
        let path = path_cstring(path.as_ref())?;
        let mut id = 0;
        Error::check(unsafe {
            sys::rats_send_directory(self.raw(), peer.to_c().as_ptr(), path.as_ptr(), &mut id)
        })?;
        Ok(id)
    }

    /// Accept an offer. `dest` is the file to write for a file, the directory
    /// to fill for a directory.
    pub fn accept_file(&self, peer: PeerId, transfer: TransferId, dest: impl AsRef<Path>) -> Result<()> {
        let dest = path_cstring(dest.as_ref())?;
        Error::check(unsafe { sys::rats_accept_file(self.raw(), peer.to_c().as_ptr(), transfer, dest.as_ptr()) })
    }

    pub fn reject_file(&self, peer: PeerId, transfer: TransferId) -> Result<()> {
        Error::check(unsafe { sys::rats_reject_file(self.raw(), peer.to_c().as_ptr(), transfer) })
    }

    /// Cancel a transfer, from either side. [`Error::NotFound`] if there is
    /// no such transfer.
    pub fn cancel_transfer(&self, peer: PeerId, transfer: TransferId) -> Result<()> {
        Error::check(unsafe { sys::rats_cancel_file(self.raw(), peer.to_c().as_ptr(), transfer) })
    }

    pub fn pause_transfer(&self, peer: PeerId, transfer: TransferId) -> Result<()> {
        Error::check(unsafe { sys::rats_pause_file(self.raw(), peer.to_c().as_ptr(), transfer) })
    }

    pub fn resume_transfer(&self, peer: PeerId, transfer: TransferId) -> Result<()> {
        Error::check(unsafe { sys::rats_resume_file(self.raw(), peer.to_c().as_ptr(), transfer) })
    }

    // ─── Ping ───────────────────────────────────────────────────────────────

    /// Measure the round trip to every peer.
    pub fn enable_ping(&self) -> Result<()> {
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_enable_ping(self.raw()) })
    }

    /// The last measured round trip to a peer; `None` if ping is not enabled
    /// or no answer came yet.
    pub fn rtt(&self, peer: PeerId) -> Option<Duration> {
        let ms = unsafe { sys::rats_peer_rtt_ms(self.raw(), peer.to_c().as_ptr()) };
        u64::try_from(ms).ok().map(Duration::from_millis)
    }

    // ─── Reconnection ───────────────────────────────────────────────────────

    /// Redial dropped peers with exponential backoff. Every address dialed is
    /// remembered; with [`Config::data_dir`](crate::Config::data_dir) the list
    /// survives restarts.
    pub fn enable_reconnect(&self) -> Result<()> {
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_enable_reconnect(self.raw()) })
    }

    /// [`enable_reconnect`](Node::enable_reconnect), and also redial a *lost*
    /// peer (gone quiet past the idle timeout, or stopped answering; not one
    /// that left) where it was last seen, for up to `lost_for`, until it is
    /// back over any route. Use instead of `enable_reconnect`.
    pub fn enable_reconnect_lost(&self, lost_for: Duration) -> Result<()> {
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_enable_reconnect_lost(self.raw(), millis(lost_for)) })
    }

    /// Keep `host:port` connected. Works while running.
    pub fn add_reconnect(&self, host: &str, port: u16) -> Result<()> {
        with_cstr(host, |h| Error::check(unsafe { sys::rats_add_reconnect(self.raw(), h, port) }))?
    }

    /// Stop keeping `host:port` connected, and forget it.
    pub fn remove_reconnect(&self, host: &str, port: u16) -> Result<()> {
        with_cstr(host, |h| Error::check(unsafe { sys::rats_remove_reconnect(self.raw(), h, port) }))?
    }
}

#[cfg(feature = "bittorrent")]
impl Node {
    /// The BitTorrent client, on its own sockets. Enable the DHT first and it
    /// shares the node's.
    pub fn enable_bittorrent(&self, config: &crate::BtConfig) -> Result<()> {
        let download_path = config.download_path.as_deref().map(path_cstring).transpose()?;
        let c = sys::rats_bt_config_t {
            listen_port: config.listen_port,
            download_path: download_path.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
            outgoing_encryption: config.outgoing_encryption.to_c(),
            incoming_encryption: config.incoming_encryption.to_c(),
            disable_outgoing_utp: config.disable_outgoing_utp.into(),
            disable_incoming_utp: config.disable_incoming_utp.into(),
        };
        let _lifecycle = self.lifecycle()?;
        Error::check(unsafe { sys::rats_enable_bittorrent(self.raw(), &c) })
    }

    /// Start a download from a magnet link; the metadata is fetched from
    /// peers. `save_path` `None` uses the configured download path.
    pub fn bt_add_magnet(&self, magnet_uri: &str, save_path: Option<&Path>) -> Result<()> {
        let save = save_path.map(path_cstring).transpose()?;
        with_cstr(magnet_uri, |m| {
            Error::check(unsafe {
                sys::rats_bt_add_magnet(self.raw(), m, save.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()))
            })
        })?
    }

    /// Start a download from a .torrent file.
    pub fn bt_add_torrent_file(&self, torrent: impl AsRef<Path>, save_path: Option<&Path>) -> Result<()> {
        let torrent = path_cstring(torrent.as_ref())?;
        let save = save_path.map(path_cstring).transpose()?;
        Error::check(unsafe {
            sys::rats_bt_add_torrent_file(
                self.raw(),
                torrent.as_ptr(),
                save.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            )
        })
    }

    /// Remove a torrent by its 40-character hex info-hash. Downloaded files
    /// are kept.
    pub fn bt_remove_torrent(&self, info_hash_hex: &str) -> Result<()> {
        with_cstr(info_hash_hex, |h| Error::check(unsafe { sys::rats_bt_remove_torrent(self.raw(), h) }))?
    }
}
