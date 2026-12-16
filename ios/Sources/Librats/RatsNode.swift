import CLibrats
import Foundation

/// A librats peer-to-peer node.
///
/// ```swift
/// var config = RatsNode.Configuration()
/// config.protocolName = "myapp/1.0"
/// config.dataDirectory = appSupport.appendingPathComponent("rats")
/// let node = try RatsNode(configuration: config, callbackQueue: .main)
///
/// try node.onPeerConnected { peer in print("connected", peer) }
/// try node.onMessage(channel: "chat") { peer, data in
///     print(peer, String(decoding: data, as: UTF8.self))
/// }
/// try node.start()
/// try node.connect(host: "192.168.1.42", port: 8080)
/// try node.broadcast(Data("hello".utf8), on: "chat")
/// ```
///
/// **Order.** Configure at `init`, then enable the subsystems you want and
/// register handlers, then `start()`. Enabling a subsystem and registering a
/// node-level handler after `start()` throws `.alreadyStarted`: the library reads
/// those tables from its I/O threads without a lock. The exceptions, fine on a
/// running node, are `subscribe`/`unsubscribe` and the JSON handlers.
///
/// **Threading.** Every method may be called from any thread. Handlers run on the
/// `callbackQueue` given at `init` -- a private serial queue by default, so they
/// arrive in order and never block the network. With `callbackQueue: nil` they
/// run inline on a library thread instead: the least latency, but such a handler
/// must be quick and must never block.
///
/// **Lifetime.** Releasing the node stops it and closes every connection. A
/// handler that captures the node keeps it alive -- capture it `weak`.
///
/// **iOS.** An app is suspended shortly after it leaves the foreground and its
/// sockets are torn down whatever it does. `stop()` when the scene goes to the
/// background and `start()` again on return; with a `dataDirectory` the node
/// keeps its id, and `enableReconnect` redials the peers it had.
public final class RatsNode: @unchecked Sendable {
    let handle: rats_t
    let store = HandlerStore()
    let callbackQueue: DispatchQueue?
    private let channelsLock = NSLock()
    private var channels: [String: ChannelHandlers] = [:]

    /// This node's id.
    public let localID: PeerID
    /// The application protocol bound into the handshake.
    public let protocolName: String

    /// Create a node. No socket is opened until `start()`.
    ///
    /// - Parameter callbackQueue: where handlers run; nil runs them inline on a
    ///   library thread (see the type's documentation).
    /// - Throws: `.invalidArgument` for an impossible configuration (no
    ///   transport, a preferred transport that is turned off).
    public init(configuration: Configuration = Configuration(),
                callbackQueue: DispatchQueue? = DispatchQueue(label: "librats.callbacks")) throws {
        guard !configuration.transports.isEmpty else {
            throw RatsError(.invalidArgument, operation: "init: transports is empty")
        }
        let created: rats_t? = configuration.withCConfig { rats_create($0) }
        guard let created else {
            throw RatsError(.invalidArgument, operation: "init",
                            message: String(cString: rats_last_error_message()))
        }
        handle = created
        self.callbackQueue = callbackQueue
        localID = String(cString: rats_local_id(created))
        protocolName = String(cString: rats_protocol(created))
    }

    deinit {
        let handle = handle
        if CallbackThread.isActive {
            // The last reference went inside one of this node's own inline
            // handlers. Destroying here would join the thread running it, which
            // the library refuses; do it from another thread, keeping the
            // handlers alive until it has returned.
            let store = store
            DispatchQueue.global(qos: .utility).async {
                rats_destroy(handle)
                withExtendedLifetime(store) {}
            }
        } else {
            rats_destroy(handle)
        }
    }

    // MARK: - lifecycle

    /// Open the sockets, start the I/O threads and every enabled subsystem.
    /// - Throws: `.bind` if the listen port is taken, `.alreadyStarted`.
    public func start() throws {
        try check(rats_start(handle), "start")
    }

    /// Close every connection and stop. Idempotent; `start()` runs the node again
    /// with every subsystem and handler it had.
    ///
    /// Called from an inline handler (no callback queue), the stop happens on
    /// another thread shortly after this returns: stopping joins the thread the
    /// handler is running on.
    public func stop() {
        if CallbackThread.isActive {
            DispatchQueue.global(qos: .utility).async { [self] in rats_stop(handle) }
        } else {
            rats_stop(handle)
        }
    }

    // MARK: - this node

    /// The bound listen port (the real one when 0 was asked for); 0 before start.
    public var listenPort: UInt16 { rats_listen_port(handle) }

    /// Transports actually running. Can be narrower than configured: a UDP socket
    /// that cannot be bound leaves the node TCP-only rather than failing to start.
    /// Empty when not running.
    public var transports: Set<Transport> { Set(transportMask: rats_transports(handle)) }

    /// See `NatMapping`. Starts `.unknown` and settles as UDP peers report in.
    public var natMapping: NatMapping { NatMapping(rats_nat_mapping(handle)) }

    /// This node's own addresses as peers report seeing it ("ip:port").
    public var observedAddresses: [String] {
        takeStrings { rats_observed_addresses(handle, $0) }
    }

    // MARK: - peers

    /// Dial host:port, a literal or a hostname. Non-blocking: success arrives as
    /// `onPeerConnected`, failure as `onDialFailed`.
    public func connect(host: String, port: UInt16) throws {
        try check(rats_connect(handle, host, port), "connect")
    }

    /// Close the connection to a peer. Throws `.noSuchPeer` if it is not connected.
    public func disconnect(_ peer: PeerID) throws {
        try check(rats_disconnect(handle, peer), "disconnect")
    }

    public var peerCount: Int { rats_peer_count(handle) }

    /// Ids of the connected peers.
    public var peers: [PeerID] { takeStrings { rats_peer_ids(handle, $0) } }

    /// What the node knows about a connected peer; nil if it is not connected.
    public func peerInfo(_ peer: PeerID) -> PeerInfo? {
        var info = rats_peer_info_t()
        guard rats_peer_info(handle, peer, &info) == RATS_OK else { return nil }
        return PeerInfo(info)
    }

    /// Cap on established peers (0 = unlimited). Can be changed while running.
    public var maxPeers: Int {
        get { rats_max_peers(handle) }
        set { rats_set_max_peers(handle, Swift.max(0, newValue)) }
    }

    // MARK: - messaging

    /// Queue bytes for one peer on a named channel. The bytes are copied before
    /// this returns.
    ///
    /// Without a `lifetime` the message is reliable: it arrives, in order with
    /// everything else this node sends on its channels. With one it is *live* --
    /// worth delivering only within that many seconds (30 at most): repaired
    /// while it can still arrive in time, dropped whole once it cannot, never
    /// delivered partly or twice, ordered with nothing (number them if order
    /// matters). Made for audio and video frames; at most 4 MiB. The receiver
    /// needs nothing special.
    ///
    /// If you send in bulk, check `isWritable(_:)` after each send: it is the
    /// only warning before the peer is dropped as a slow consumer.
    ///
    /// - Throws: `.noSuchPeer`, or `.invalidArgument` for a live message over 4 MiB.
    public func send<Bytes: ContiguousBytes>(_ data: Bytes, to peer: PeerID, on channel: String,
                                             lifetime: TimeInterval? = nil) throws {
        let ms = milliseconds(lifetime ?? 0)
        try data.withUnsafeBytes { buffer in
            try check(rats_send(handle, peer, channel, buffer.baseAddress, buffer.count, ms), "send")
        }
    }

    /// `send` to every connected peer.
    public func broadcast<Bytes: ContiguousBytes>(_ data: Bytes, on channel: String,
                                                  lifetime: TimeInterval? = nil) throws {
        let ms = milliseconds(lifetime ?? 0)
        try data.withUnsafeBytes { buffer in
            try check(rats_broadcast(handle, channel, buffer.baseAddress, buffer.count, ms), "broadcast")
        }
    }

    /// Whether a peer's send queue still has room; false also when it is not
    /// connected. False means stop: what you sent was queued and nothing was
    /// dropped, but keep going and the peer is dropped as a slow consumer. Resume
    /// on `onPeerWritable`. Exact right after a `send`: it counts the bytes just
    /// handed over.
    public func isWritable(_ peer: PeerID) -> Bool {
        rats_peer_writable(handle, peer) != 0
    }

    /// The latest path sample for a peer; nil if it is not connected or nothing
    /// was sampled yet (sampling needs `pathSampleInterval` or an `onPeerPath`
    /// handler).
    public func pathStats(for peer: PeerID) -> PathStats? {
        var stats = rats_path_stats_t()
        guard rats_path_stats(handle, peer, &stats) == RATS_OK else { return nil }
        return PathStats(stats)
    }

    // MARK: - events (register before start)
    //
    // Each call adds a handler; several may coexist.

    /// Messages arriving on `channel`. The first handler of a channel must be
    /// registered before `start()`; more for the same channel may follow at any
    /// time.
    public func onMessage(channel: String,
                          _ handler: @escaping @Sendable (PeerID, Data) -> Void) throws {
        let added = Handler<(PeerID, Data)>(queue: callbackQueue, body: handler)
        // The library keeps one handler per channel, so the channel's handlers
        // are fanned out here: the library gets a ChannelHandlers once.
        channelsLock.lock()
        defer { channelsLock.unlock() }
        if let existing = channels[channel] {
            existing.add(added)
            return
        }
        let fanOut = store.keep(ChannelHandlers(added))
        try check(rats_on(handle, channel, { user, peer, data, len in
            guard let user, let peer else { return }
            let fanOut = Unmanaged<ChannelHandlers>.fromOpaque(user).takeUnretainedValue()
            fanOut.deliver((String(cString: peer), copyBytes(data, len)))
        }, Unmanaged.passUnretained(fanOut).toOpaque()), "onMessage")
        channels[channel] = fanOut
    }

    public func onPeerConnected(_ handler: @escaping @Sendable (PeerID) -> Void) throws {
        let box = store.keep(Handler<PeerID>(queue: callbackQueue, body: handler))
        try check(rats_on_peer_connected(handle, { user, peer in
            guard let peer else { return }
            Handler<PeerID>.from(user)?.deliver(String(cString: peer))
        }, box.opaque), "onPeerConnected")
    }

    /// `reason` is worth branching on: `.slowConsumer` means this node kept
    /// sending past the peer's queue limit, and redialing without slowing down
    /// repeats it.
    public func onPeerDisconnected(_ handler: @escaping @Sendable (PeerID, CloseReason) -> Void) throws {
        let box = store.keep(Handler<(PeerID, CloseReason)>(queue: callbackQueue, body: handler))
        try check(rats_on_peer_disconnected(handle, { user, peer, reason in
            guard let peer else { return }
            Handler<(PeerID, CloseReason)>.from(user)?.deliver((String(cString: peer), CloseReason(reason)))
        }, box.opaque), "onPeerDisconnected")
    }

    /// A dial to a numeric address failed over every transport tried -- one made
    /// by `connect` or by a discovery subsystem. `address` is "ip:port"; a dial
    /// by hostname is not reported.
    public func onDialFailed(_ handler: @escaping @Sendable (String) -> Void) throws {
        let box = store.keep(Handler<String>(queue: callbackQueue, body: handler))
        try check(rats_on_dial_failed(handle, { user, address in
            guard let address else { return }
            Handler<String>.from(user)?.deliver(String(cString: address))
        }, box.opaque), "onDialFailed")
    }

    /// A peer whose queue had filled has drained back under its mark: the other
    /// half of `isWritable(_:)` returning false.
    public func onPeerWritable(_ handler: @escaping @Sendable (PeerID) -> Void) throws {
        let box = store.keep(Handler<PeerID>(queue: callbackQueue, body: handler))
        try check(rats_on_peer_writable(handle, { user, peer in
            guard let peer else { return }
            Handler<PeerID>.from(user)?.deliver(String(cString: peer))
        }, box.opaque), "onPeerWritable")
    }

    /// A path sample of every connected peer, every `pathSampleInterval` (0.1 s
    /// if unset). Registering one turns sampling on; prefer `pathStats(for:)`
    /// when you need the figures only now and then.
    public func onPeerPath(_ handler: @escaping @Sendable (PeerID, PathStats) -> Void) throws {
        let box = store.keep(Handler<(PeerID, PathStats)>(queue: callbackQueue, body: handler))
        try check(rats_on_peer_path(handle, { user, peer, stats in
            guard let peer, let stats else { return }
            Handler<(PeerID, PathStats)>.from(user)?.deliver((String(cString: peer), PathStats(stats.pointee)))
        }, box.opaque), "onPeerPath")
    }
}
