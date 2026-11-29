import CLibrats
import Foundation

// Opt-in capabilities. Each `enable…` must come before `start()`; using a
// subsystem that was never enabled throws `.notEnabled`.

// MARK: - discovery

extension RatsNode {
    /// Find peers on the mainline DHT: announce and search `discoveryKey`, and
    /// dial what is found. nil key: the node's protocol, so only nodes that could
    /// complete a handshake find each other. Port 0 is ephemeral.
    public func enableDHT(port: UInt16 = 0, discoveryKey: String? = nil) throws {
        try withOptionalCString(discoveryKey) { key in
            try check(rats_enable_dht(handle, port, key), "enableDHT")
        }
    }

    /// The keys the DHT announces and searches from now on, in place of the
    /// discovery key or the keys set before: a new one is searched at once, one
    /// gone no longer is. An empty array leaves none. Works after `start()` too,
    /// so a node can join and leave rooms without being recreated.
    public func setDHTKeys(_ keys: [String]) throws {
        let copies = keys.map { strdup($0) }
        defer { copies.forEach { free($0) } }
        let pointers = copies.map { UnsafePointer($0) }
        try pointers.withUnsafeBufferPointer { buffer in
            try check(rats_dht_set_keys(handle, buffer.baseAddress, buffer.count), "setDHTKeys")
        }
    }

    /// Find peers on the local network over mDNS. On iOS 14+ raw multicast needs
    /// the `com.apple.developer.networking.multicast` entitlement, which Apple
    /// grants on request, plus `NSLocalNetworkUsageDescription` in Info.plist.
    public func enableMDNS() throws {
        try check(rats_enable_mdns(handle), "enableMDNS")
    }

    /// Peer exchange: connected peers trade the addresses of peers they hold, so
    /// one contact is enough to find the rest of the mesh.
    public func enablePeerExchange() throws {
        try check(rats_enable_peer_exchange(handle), "enablePeerExchange")
    }
}

// MARK: - NAT traversal

extension RatsNode {
    /// Ask the router to forward the listen port, over UPnP IGD and/or NAT-PMP.
    /// Moot behind carrier-grade NAT, which is most cellular networks.
    public func enablePortMapping(upnp: Bool = true, natPMP: Bool = true) throws {
        try check(rats_enable_port_mapping(handle, upnp ? 1 : 0, natPMP ? 1 : 0), "enablePortMapping")
    }

    /// UDP hole punching: reach a peer behind a NAT by having a peer both sides
    /// share arrange for the two to dial each other at once. Every node involved
    /// needs it. `serveRendezvous` also passes other peers' rendezvous along -- a
    /// few dozen bytes per punch; a mesh where nobody does that cannot punch.
    public func enableHolePunch(serveRendezvous: Bool = true) throws {
        try check(rats_enable_hole_punch(handle, serveRendezvous ? 1 : 0), "enableHolePunch")
    }

    /// Start punching to a peer; success arrives as `onPeerConnected`. False when
    /// there is nothing to do or try: already connected, already punching, or no
    /// external endpoint of this node known yet (that takes one UDP peer).
    @discardableResult
    public func punch(_ peer: PeerID) throws -> Bool {
        try declinable(rats_punch_peer(handle, peer), "punch")
    }

    /// Relaying: reach a peer nothing else can, through a node both ends are
    /// connected to. Encryption stays end to end; `peerInfo` reports `.relay`.
    /// `serve` also carries *other* peers' connections at the cost of their
    /// bandwidth -- rarely what a phone wants. With hole punching enabled too, a
    /// punch that cannot work falls back to a relay, and a relayed peer is
    /// upgraded to a direct link when a later punch succeeds.
    public func enableRelay(serve: Bool = false) throws {
        try check(rats_enable_relay(handle, serve ? 1 : 0), "enableRelay")
    }

    /// Start a relayed connection; success arrives as `onPeerConnected`. False
    /// when already connected, already trying or cooling down, or no connected
    /// peer can carry it.
    @discardableResult
    public func connectViaRelay(_ peer: PeerID) throws -> Bool {
        try declinable(rats_connect_via_relay(handle, peer), "connectViaRelay")
    }

    private func declinable(_ err: rats_error_t, _ operation: String) throws -> Bool {
        if err == RATS_ERR_DECLINED { return false }
        try check(err, operation)
        return true
    }
}

// MARK: - pub/sub

extension RatsNode {
    /// GossipSub: each subscribed topic keeps a bounded mesh, messages are pushed
    /// along it, and a lazy IHAVE/IWANT layer recovers what was missed. Delivery
    /// is best-effort and unordered.
    public func enablePubSub() throws {
        try check(rats_enable_pubsub(handle), "enablePubSub")
    }

    /// Subscribe to a topic; subscribing again replaces the handler. Fine on a
    /// running node.
    ///
    /// A subscribed publisher hears itself, with `peer` set to its own `localID`.
    /// A fresh subscription is announced asynchronously, so publishing right
    /// after subscribing may reach nobody yet. Topics are shared by every node on
    /// the same protocol; prefix them if that matters.
    public func subscribe(_ topic: String,
                          _ handler: @escaping @Sendable (PeerID, String, Data) -> Void) throws {
        let box = store.keep(Handler<(PeerID, String, Data)>(queue: callbackQueue, body: handler))
        try check(rats_subscribe(handle, topic, { user, peer, topic, data, len in
            guard let peer, let topic else { return }
            Handler<(PeerID, String, Data)>.from(user)?
                .deliver((String(cString: peer), String(cString: topic), copyBytes(data, len)))
        }, box.opaque), "subscribe")
    }

    public func unsubscribe(_ topic: String) throws {
        try check(rats_unsubscribe(handle, topic), "unsubscribe")
    }

    public func publish<Bytes: ContiguousBytes>(_ data: Bytes, to topic: String) throws {
        try data.withUnsafeBytes { buffer in
            try check(rats_publish(handle, topic, buffer.baseAddress, buffer.count), "publish")
        }
    }
}

// MARK: - JSON messaging

extension RatsNode {
    /// Typed messages carrying a JSON document, as text. Pair with `JSONEncoder`
    /// / `JSONDecoder` for Codable types.
    public func enableJSON() throws {
        try check(rats_enable_json(handle), "enableJSON")
    }

    /// Add a handler for messages of `type`. Fine on a running node.
    public func onJSON(type: String, _ handler: @escaping @Sendable (PeerID, String) -> Void) throws {
        try check(rats_on_json(handle, type, Self.jsonCallback, jsonBox(handler)), "onJSON")
    }

    /// Like `onJSON`; the handler is removed after its first message.
    public func onceJSON(type: String, _ handler: @escaping @Sendable (PeerID, String) -> Void) throws {
        try check(rats_once_json(handle, type, Self.jsonCallback, jsonBox(handler)), "onceJSON")
    }

    /// Remove every handler of `type`.
    public func offJSON(type: String) throws {
        try check(rats_off_json(handle, type), "offJSON")
    }

    /// Throws `.invalidArgument` if `json` is not valid JSON, `.noSuchPeer`.
    public func sendJSON(_ json: String, type: String, to peer: PeerID) throws {
        try check(rats_send_json(handle, peer, type, json), "sendJSON")
    }

    public func broadcastJSON(_ json: String, type: String) throws {
        try check(rats_broadcast_json(handle, type, json), "broadcastJSON")
    }

    private func jsonBox(_ handler: @escaping @Sendable (PeerID, String) -> Void) -> UnsafeMutableRawPointer {
        store.keep(Handler<(PeerID, String)>(queue: callbackQueue, body: handler)).opaque
    }

    private static let jsonCallback: rats_json_cb = { user, peer, json in
        guard let peer, let json else { return }
        Handler<(PeerID, String)>.from(user)?.deliver((String(cString: peer), String(cString: json)))
    }
}

// MARK: - file transfer

extension RatsNode {
    /// Push file transfer: the sender offers, the receiver accepts. Files stream
    /// from and to disk; nothing is held in memory whole.
    ///
    /// `temporaryDirectory` holds partial downloads until their SHA-256 checks
    /// out and they move into place. It is required because the library default
    /// is the process working directory, which an iOS app cannot write to; use
    /// a directory under Caches.
    public func enableFileTransfer(temporaryDirectory: URL) throws {
        try withPath(temporaryDirectory) { dir in
            try check(rats_enable_file_transfer(handle, dir), "enableFileTransfer")
        }
    }

    /// An incoming transfer needs an answer. One handler; a later call replaces
    /// it. Before start.
    public func onFileOffer(_ handler: @escaping @Sendable (FileOffer) -> Void) throws {
        let box = store.keep(Handler<FileOffer>(queue: callbackQueue, body: handler))
        try check(rats_on_file_offer(handle, { user, peer, id, name, size, isDirectory in
            guard let peer else { return }
            Handler<FileOffer>.from(user)?.deliver(FileOffer(
                peer: String(cString: peer), transferID: id,
                name: name.map { String(cString: $0) } ?? "", size: size,
                isDirectory: isDirectory != 0))
        }, box.opaque), "onFileOffer")
    }

    /// Progress of transfers in both directions, on the library's cadence rather
    /// than per chunk. One handler; a later call replaces it. Before start.
    public func onFileProgress(_ handler: @escaping @Sendable (FileProgress) -> Void) throws {
        let box = store.keep(Handler<FileProgress>(queue: callbackQueue, body: handler))
        try check(rats_on_file_progress(handle, { user, progress in
            guard let progress else { return }
            Handler<FileProgress>.from(user)?.deliver(FileProgress(progress.pointee))
        }, box.opaque), "onFileProgress")
    }

    /// A transfer finished either way. One handler; a later call replaces it.
    /// Before start.
    public func onFileComplete(_ handler: @escaping @Sendable (FileCompletion) -> Void) throws {
        let box = store.keep(Handler<FileCompletion>(queue: callbackQueue, body: handler))
        try check(rats_on_file_complete(handle, { user, peer, id, success, path in
            guard let peer else { return }
            Handler<FileCompletion>.from(user)?.deliver(FileCompletion(
                transferID: id, peer: String(cString: peer), success: success != 0,
                path: path.map { String(cString: $0) } ?? ""))
        }, box.opaque), "onFileComplete")
    }

    /// Offer a file to a connected peer.
    /// - Throws: `.noSuchPeer`, `.notFound` if the file cannot be read.
    @discardableResult
    public func sendFile(at url: URL, to peer: PeerID) throws -> TransferID {
        var id: UInt64 = 0
        try withPath(url) { path in
            try check(rats_send_file(handle, peer, path, &id), "sendFile")
        }
        return id
    }

    /// Offer a directory tree as one transfer.
    @discardableResult
    public func sendDirectory(at url: URL, to peer: PeerID) throws -> TransferID {
        var id: UInt64 = 0
        try withPath(url) { path in
            try check(rats_send_directory(handle, peer, path, &id), "sendDirectory")
        }
        return id
    }

    /// Accept an offer. `destination` is the file to write for a file, the
    /// directory to fill for a directory.
    public func acceptFile(_ transferID: TransferID, from peer: PeerID, to destination: URL) throws {
        try withPath(destination) { path in
            try check(rats_accept_file(handle, peer, transferID, path), "acceptFile")
        }
    }

    public func rejectFile(_ transferID: TransferID, from peer: PeerID) throws {
        try check(rats_reject_file(handle, peer, transferID), "rejectFile")
    }

    /// Control a running transfer from either side; `.notFound` if there is none.
    public func cancelTransfer(_ transferID: TransferID, with peer: PeerID) throws {
        try check(rats_cancel_file(handle, peer, transferID), "cancelTransfer")
    }

    public func pauseTransfer(_ transferID: TransferID, with peer: PeerID) throws {
        try check(rats_pause_file(handle, peer, transferID), "pauseTransfer")
    }

    public func resumeTransfer(_ transferID: TransferID, with peer: PeerID) throws {
        try check(rats_resume_file(handle, peer, transferID), "resumeTransfer")
    }
}

// MARK: - ping and reconnection

extension RatsNode {
    /// Probe every peer's round trip periodically.
    public func enablePing() throws {
        try check(rats_enable_ping(handle), "enablePing")
    }

    /// The last measured round trip to a peer; nil until a probe was answered.
    /// (`pathStats(for:)?.smoothedRTT` has the transport's own figure without
    /// any probing.)
    public func roundTripTime(to peer: PeerID) -> TimeInterval? {
        let ms = rats_peer_rtt_ms(handle, peer)
        return ms < 0 ? nil : TimeInterval(ms) / 1000
    }

    /// Redial dropped peers with exponential backoff. Every address dialed is
    /// remembered; with a `dataDirectory` the list survives restarts.
    public func enableReconnect() throws {
        try check(rats_enable_reconnect(handle), "enableReconnect")
    }

    /// `enableReconnect()`, and a peer *lost* -- its connection closed by neither
    /// side: gone quiet, or stopped answering -- is dialed again where it was
    /// last known for `lostFor`, until it is back over any route. A peer that
    /// left is not. Made for a phone that changes networks. Instead of
    /// `enableReconnect()`, not as well.
    public func enableReconnect(lostFor: TimeInterval) throws {
        try check(rats_enable_reconnect_lost(handle, milliseconds(lostFor)), "enableReconnect")
    }

    /// Keep host:port connected. Fine on a running node.
    public func addReconnect(host: String, port: UInt16) throws {
        try check(rats_add_reconnect(handle, host, port), "addReconnect")
    }

    /// Stop keeping host:port connected and forget it.
    public func removeReconnect(host: String, port: UInt16) throws {
        try check(rats_remove_reconnect(handle, host, port), "removeReconnect")
    }
}
