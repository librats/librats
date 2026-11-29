import { NitroModules } from 'react-native-nitro-modules'
import type {
  CloseReason,
  FileCompletion,
  FileOffer,
  FileProgress,
  FileTransferConfig,
  NatMapping,
  NativeNode,
  NodeConfig,
  PathStats,
  PeerEvent,
  PeerInfo,
  PubSubConfig,
  TransferStats,
  Transport,
} from './specs/Native.nitro'
import { encodeUtf8 } from './utf8'

/** Removes the listener it was returned for. Safe to call more than once. */
export type Unsubscribe = () => void

/** What can be sent: bytes, or text (sent as UTF-8). */
export type Payload = ArrayBuffer | Uint8Array | string

export interface SendOptions {
  /**
   * Make it a *live* message, worth delivering only within this many ms (30000
   * at most): repaired while it can still arrive in time, dropped whole once it
   * cannot, never delivered partly or twice, ordered with nothing. Made for audio
   * and video frames; at most 4 MiB. Without it the message is reliable and
   * ordered with everything else this node sends on its channels.
   */
  lifetimeMs?: number
}

export type MessageListener = (peerId: string, data: ArrayBuffer, channel: string) => void
export type TopicListener = (peerId: string, data: ArrayBuffer, topic: string) => void
export type JsonListener = (peerId: string, value: unknown, type: string) => void

/**
 * A librats peer-to-peer node.
 *
 * ```ts
 * const node = new RatsNode({ protocol: 'myapp/1.0', dataDir })
 * node.onMessage('chat', (peerId, data) => console.log(peerId, decodeUtf8(data)))
 * node.start()
 * node.connect('192.168.1.42', 8080)
 * node.broadcast('chat', 'hello')
 * ```
 *
 * **Order.** Configuration is fixed at construction. Enable subsystems before
 * `start()`, and register the first listener of a message channel (and of
 * `onPeerPath`) before it too -- librats fixes those when the node starts.
 * Everything else -- peer events, more listeners on a channel, JSON types, topic
 * subscriptions, file events -- can be added and removed at any time, and every
 * `on…` returns its `Unsubscribe`, so they fit a `useEffect` cleanup.
 *
 * **Threading.** librats raises events on its own threads; they reach these
 * listeners on the JS thread, asynchronously. A listener that throws does not
 * stop the others; its error is rethrown on a later tick.
 *
 * **Lifecycle.** A node owns sockets and threads. iOS suspends a backgrounded
 * app and tears its sockets down regardless, and Android needs a foreground
 * service to keep them: `stop()` when the app leaves the foreground and
 * `start()` on return. With `dataDir` the node keeps its id across restarts.
 * `dispose()` releases it for good.
 */
export class RatsNode {
  private readonly native: NativeNode
  private readonly peerConnected = new Set<(peerId: string) => void>()
  private readonly peerDisconnected = new Set<(peerId: string, reason: CloseReason) => void>()
  private readonly dialFailed = new Set<(address: string) => void>()
  private readonly peerWritableListeners = new Set<(peerId: string) => void>()
  private readonly peerPath = new Set<(peerId: string, stats: PathStats) => void>()
  private readonly channels = new Map<string, Set<MessageListener>>()
  private readonly jsonTypes = new Map<string, Set<JsonListener>>()
  private readonly topics = new Map<string, Set<TopicListener>>()
  private readonly fileOffers = new Set<(offer: FileOffer) => void>()
  private readonly fileProgress = new Set<(progress: FileProgress) => void>()
  private readonly fileComplete = new Set<(completion: FileCompletion) => void>()
  private pathWired = false

  constructor(config: NodeConfig = {}) {
    this.native = NitroModules.createHybridObject<NativeNode>('NativeNode')
    this.native.configure(config)
    this.native.listenPeerEvents((event) => this.dispatchPeerEvent(event))
  }

  // ─── lifecycle ───

  /** Open the sockets and start every enabled subsystem. Throws if the port is taken. */
  start(): void {
    this.native.start()
  }

  /** Close every connection and stop. `start()` again keeps subsystems and listeners. */
  stop(): void {
    this.native.stop()
  }

  /** Stop and release the native node. The object is unusable afterwards. */
  dispose(): void {
    this.native.stop()
    this.native.dispose()
  }

  get isRunning(): boolean {
    return this.native.isRunning
  }

  // ─── this node ───

  /** This node's self-certifying id as 64-char hex: it *is* its public key. */
  get localId(): string {
    return this.native.localId
  }

  get protocol(): string {
    return this.native.protocol
  }

  /** The bound port (the real one when 0 was asked for); 0 before start. */
  get listenPort(): number {
    return this.native.listenPort
  }

  /** Transports actually running; can be narrower than configured. Empty when stopped. */
  get transports(): Transport[] {
    return this.native.transports
  }

  /** Starts 'unknown' and settles as UDP peers report where they see this node. */
  get natMapping(): NatMapping {
    return this.native.natMapping
  }

  /** This node's own addresses as peers report seeing it ("ip:port"). */
  observedAddresses(): string[] {
    return this.native.observedAddresses()
  }

  // ─── peers ───

  /** Dial host:port. Non-blocking: success is `onPeerConnected`, failure `onDialFailed`. */
  connect(host: string, port: number): void {
    this.native.connect(host, port)
  }

  /** False if the peer is not connected. */
  disconnect(peerId: string): boolean {
    return this.native.disconnect(peerId)
  }

  get peerCount(): number {
    return this.native.peerCount
  }

  peerIds(): string[] {
    return this.native.peerIds()
  }

  /** Undefined if the peer is not connected. */
  peerInfo(peerId: string): PeerInfo | undefined {
    return this.native.peerInfo(peerId)
  }

  /** Cap on established peers (0 = unlimited); can change while running. */
  get maxPeers(): number {
    return this.native.maxPeers
  }

  set maxPeers(value: number) {
    this.native.maxPeers = value
  }

  // ─── messaging ───

  /**
   * Send to one peer on a named channel. The bytes are copied before this
   * returns.
   *
   * False means the peer is not connected, or its queue is out of room -- then
   * the message *was* queued, and false asks you to pause until
   * `onPeerWritable`. Keep sending regardless and the peer is dropped with
   * 'slow_consumer'.
   */
  send(peerId: string, channel: string, data: Payload, options?: SendOptions): boolean {
    return this.native.send(peerId, channel, toBuffer(data), options?.lifetimeMs ?? 0)
  }

  /** `send()` to every peer. False when any of them is out of room. */
  broadcast(channel: string, data: Payload, options?: SendOptions): boolean {
    return this.native.broadcast(channel, toBuffer(data), options?.lifetimeMs ?? 0)
  }

  /** Whether a peer's queue has room; false also for a peer that is not connected. */
  peerWritable(peerId: string): boolean {
    return this.native.peerWritable(peerId)
  }

  /**
   * The latest path sample for a peer; undefined if it is not connected or
   * nothing was sampled yet (sampling needs `pathSampleMs` or an `onPeerPath`
   * listener).
   */
  pathStats(peerId: string): PathStats | undefined {
    return this.native.pathStats(peerId)
  }

  /**
   * Messages arriving on `channel`. The first listener of a channel must come
   * before `start()`; later ones, and removing any, work at any time.
   */
  onMessage(channel: string, listener: MessageListener): Unsubscribe {
    let listeners = this.channels.get(channel)
    if (listeners === undefined) {
      const created = new Set<MessageListener>()
      this.native.listenChannel(channel, (peerId, ch, data) => emit(created, peerId, data, ch))
      this.channels.set(channel, created)
      listeners = created
    }
    return add(listeners, listener)
  }

  // ─── peer events ───

  onPeerConnected(listener: (peerId: string) => void): Unsubscribe {
    return add(this.peerConnected, listener)
  }

  /** Branch on `reason`: 'slow_consumer' means this node sent too fast. */
  onPeerDisconnected(listener: (peerId: string, reason: CloseReason) => void): Unsubscribe {
    return add(this.peerDisconnected, listener)
  }

  /**
   * A dial to a numeric address failed over every transport tried -- from
   * `connect()` or a discovery subsystem. A dial by hostname is not reported.
   */
  onDialFailed(listener: (address: string) => void): Unsubscribe {
    return add(this.dialFailed, listener)
  }

  /** A peer whose queue had filled has room again. */
  onPeerWritable(listener: (peerId: string) => void): Unsubscribe {
    return add(this.peerWritableListeners, listener)
  }

  /**
   * A path sample of every peer, every `pathSampleMs` (100 ms if unset). The
   * first listener must come before `start()` and turns sampling on; each sample
   * crosses to the JS thread, so prefer `pathStats()` when you need the figures
   * only now and then.
   */
  onPeerPath(listener: (peerId: string, stats: PathStats) => void): Unsubscribe {
    if (!this.pathWired) {
      this.native.listenPeerPath((peerId, stats) => emit(this.peerPath, peerId, stats))
      this.pathWired = true
    }
    return add(this.peerPath, listener)
  }

  // ─── discovery and NAT traversal (enable before start) ───

  /**
   * Find peers on the mainline DHT, announcing and searching `discoveryKey`
   * (default: the protocol, so only nodes that could handshake meet).
   */
  enableDht(options?: { port?: number; discoveryKey?: string }): void {
    this.native.enableDht(options?.port ?? 0, options?.discoveryKey)
  }

  /**
   * Replace the keys the DHT announces and searches; an empty array leaves none.
   * Works after `start()` too, so rooms can be joined and left on a live node.
   */
  setDhtKeys(keys: string[]): void {
    this.native.dhtSetKeys(keys)
  }

  /**
   * Find peers on the local network. On iOS 14+ raw multicast needs the
   * com.apple.developer.networking.multicast entitlement (granted by Apple on
   * request) and NSLocalNetworkUsageDescription.
   */
  enableMdns(): void {
    this.native.enableMdns()
  }

  /** Connected peers trade addresses, so one contact is enough to find the mesh. */
  enablePeerExchange(): void {
    this.native.enablePeerExchange()
  }

  /** Ask the router to forward the listen port. Moot behind cellular CGNAT. */
  enablePortMapping(options?: { upnp?: boolean; natpmp?: boolean }): void {
    this.native.enablePortMapping(options?.upnp ?? true, options?.natpmp ?? true)
  }

  /**
   * UDP hole punching through a peer both sides share. Every node involved needs
   * it; `serveRendezvous` (default true) also passes other peers' rendezvous
   * along, a few dozen bytes each -- a mesh where nobody does cannot punch.
   */
  enableHolePunch(options?: { serveRendezvous?: boolean }): void {
    this.native.enableHolePunch(options?.serveRendezvous ?? true)
  }

  /**
   * Start punching to a peer; success is `onPeerConnected`. False when there is
   * nothing to do or try: already connected, already punching, or no external
   * endpoint of this node known yet.
   */
  punchPeer(peerId: string): boolean {
    return this.native.punchPeer(peerId)
  }

  /**
   * Reach a peer nothing else can, through a node both ends hold; encryption
   * stays end to end. `serve` (default false) also carries other peers'
   * traffic -- rarely what a phone wants.
   */
  enableRelay(options?: { serve?: boolean }): void {
    this.native.enableRelay(options?.serve ?? false)
  }

  /** Start a relayed connection. False when already connected, trying, or no peer can carry it. */
  connectViaRelay(peerId: string): boolean {
    return this.native.connectViaRelay(peerId)
  }

  // ─── JSON messaging ───

  /** Typed messages carrying a JSON document. Before start. */
  enableJson(): void {
    this.native.enableJson()
  }

  /** Messages of `type`, parsed. Any time. */
  onJson(type: string, listener: JsonListener): Unsubscribe {
    let listeners = this.jsonTypes.get(type)
    if (listeners === undefined) {
      const created = new Set<JsonListener>()
      this.native.watchJson(type, (peerId, t, json) => emit(created, peerId, JSON.parse(json), t))
      this.jsonTypes.set(type, created)
      listeners = created
    }
    const remove = add(listeners, listener)
    return () => {
      remove()
      if (this.jsonTypes.get(type)?.size === 0) {
        this.jsonTypes.delete(type)
        this.native.unwatchJson(type)
      }
    }
  }

  /** Like `onJson`, removed after its first message. */
  onceJson(type: string, listener: JsonListener): Unsubscribe {
    const unsubscribe = this.onJson(type, (peerId, value, t) => {
      unsubscribe()
      listener(peerId, value, t)
    })
    return unsubscribe
  }

  /** `value` is serialised with JSON.stringify. False if the peer is not connected. */
  sendJson(peerId: string, type: string, value: unknown): boolean {
    return this.native.sendJson(peerId, type, stringify(value))
  }

  broadcastJson(type: string, value: unknown): void {
    this.native.broadcastJson(type, stringify(value))
  }

  // ─── file transfer ───
  //
  // Files stream natively by path: no bytes cross to JS, so a multi-gigabyte
  // transfer costs the JS thread only its progress events.

  /** Before start, on the sending and the receiving node. */
  enableFileTransfer(config: FileTransferConfig): void {
    this.native.enableFileTransfer(
      config,
      (offer) => {
        // An unanswered offer holds the sender until it times out; with nobody
        // listening, nobody will answer, so decline it now.
        if (this.fileOffers.size === 0) this.native.rejectFile(offer.peerId, offer.transferId)
        else emit(this.fileOffers, offer)
      },
      (progress) => emit(this.fileProgress, progress),
      (completion) => emit(this.fileComplete, completion)
    )
  }

  /**
   * An incoming transfer needs `acceptFile()` or `rejectFile()`. While no
   * listener is registered, offers are rejected.
   */
  onFileOffer(listener: (offer: FileOffer) => void): Unsubscribe {
    return add(this.fileOffers, listener)
  }

  /** Progress in both directions, on the library's cadence rather than per chunk. */
  onFileProgress(listener: (progress: FileProgress) => void): Unsubscribe {
    return add(this.fileProgress, listener)
  }

  /** A transfer finished. Check `success`: a failed integrity check ends here too. */
  onFileComplete(listener: (completion: FileCompletion) => void): Unsubscribe {
    return add(this.fileComplete, listener)
  }

  /**
   * Offer a file; returns its transfer id, or 0 if the file cannot be read. A
   * non-zero id does not mean the peer exists -- watch `onFileProgress` /
   * `onFileComplete`.
   */
  sendFile(peerId: string, path: string): number {
    return this.native.sendFile(peerId, path)
  }

  /** Offer a directory tree as one transfer; 0 if it cannot be read. */
  sendDirectory(peerId: string, path: string): number {
    return this.native.sendDirectory(peerId, path)
  }

  /** `destPath`: the file to write for a file, the directory to fill for a directory. */
  acceptFile(peerId: string, transferId: number, destPath: string): void {
    this.native.acceptFile(peerId, transferId, destPath)
  }

  rejectFile(peerId: string, transferId: number): void {
    this.native.rejectFile(peerId, transferId)
  }

  /** From either side; false if there is no such transfer. */
  pauseTransfer(peerId: string, transferId: number): boolean {
    return this.native.pauseTransfer(peerId, transferId)
  }

  resumeTransfer(peerId: string, transferId: number): boolean {
    return this.native.resumeTransfer(peerId, transferId)
  }

  cancelTransfer(peerId: string, transferId: number): boolean {
    return this.native.cancelTransfer(peerId, transferId)
  }

  transferStats(): TransferStats {
    return this.native.transferStats()
  }

  // ─── pub/sub (GossipSub) ───
  //
  // Each topic keeps a bounded mesh; messages are pushed along it and a lazy
  // IHAVE/IWANT layer recovers what was missed. Best-effort and unordered.

  /** Before start. */
  enablePubSub(config?: PubSubConfig): void {
    this.native.enablePubSub(config)
  }

  /**
   * Messages on `topic`; the node stays subscribed while any listener remains.
   * Any time.
   *
   * A subscribed publisher hears itself, with `peerId` its own `localId`. A
   * fresh subscription is announced asynchronously, so a publish right after it
   * may reach nobody yet (wait for `meshPeers(topic)`). Topics are shared by
   * every node on the same protocol; prefix them if that matters.
   */
  subscribe(topic: string, listener: TopicListener): Unsubscribe {
    let listeners = this.topics.get(topic)
    if (listeners === undefined) {
      const created = new Set<TopicListener>()
      this.native.subscribe(topic, (peerId, t, data) => emit(created, peerId, data, t))
      this.topics.set(topic, created)
      listeners = created
    }
    const remove = add(listeners, listener)
    return () => {
      remove()
      if (this.topics.get(topic)?.size === 0) {
        this.topics.delete(topic)
        this.native.unsubscribe(topic)
      }
    }
  }

  publish(topic: string, data: Payload): void {
    this.native.publish(topic, toBuffer(data))
  }

  subscribedTopics(): string[] {
    return [...this.topics.keys()]
  }

  /** Peers that announced interest in a topic. */
  topicPeers(topic: string): string[] {
    return this.native.topicPeers(topic)
  }

  /** This node's mesh for a topic: the peers it exchanges full messages with. */
  meshPeers(topic: string): string[] {
    return this.native.meshPeers(topic)
  }

  // ─── ping and reconnection (enable before start) ───

  enablePing(): void {
    this.native.enablePing()
  }

  /** Last measured round trip in ms; undefined until a probe was answered. */
  peerRttMs(peerId: string): number | undefined {
    return this.native.peerRttMs(peerId)
  }

  /**
   * Redial dropped peers with backoff; with `dataDir` the list survives
   * restarts. `lostForMs` also redials a peer *lost* -- its connection closed by
   * neither side, as when a phone changes networks -- where it was last seen,
   * for that long.
   */
  enableReconnect(options?: { lostForMs?: number }): void {
    this.native.enableReconnect(options?.lostForMs ?? 0)
  }

  /** Keep host:port connected. A hostname is resolved now, blocking on DNS. */
  addReconnect(host: string, port: number): void {
    this.native.addReconnect(host, port)
  }

  removeReconnect(host: string, port: number): void {
    this.native.removeReconnect(host, port)
  }

  // ─── internals ───

  private dispatchPeerEvent(event: PeerEvent): void {
    switch (event.kind) {
      case 'connected':
        return emit(this.peerConnected, event.peerId)
      case 'disconnected':
        return emit(this.peerDisconnected, event.peerId, event.reason ?? 'peer_reset')
      case 'dial_failed':
        return emit(this.dialFailed, event.address ?? '')
      case 'writable':
        return emit(this.peerWritableListeners, event.peerId)
    }
  }
}

// ─── helpers ────────────────────────────────────────────────────────────────

function add<L>(listeners: Set<L>, listener: L): Unsubscribe {
  // Wrapped so the same function registered twice is two registrations, each
  // removed by its own Unsubscribe.
  const entry = ((...args: unknown[]) => (listener as (...a: unknown[]) => void)(...args)) as L
  listeners.add(entry)
  return () => {
    listeners.delete(entry)
  }
}

function emit<A extends unknown[]>(listeners: Set<(...args: A) => void>, ...args: A): void {
  if (listeners.size === 0) return
  // A snapshot: a listener may remove itself (onceJson) or others.
  for (const listener of [...listeners]) {
    try {
      listener(...args)
    } catch (error) {
      // One listener's bug must not starve the rest; rethrown on its own tick it
      // still reaches React Native's error handling.
      const later = (globalThis as { setTimeout?: (fn: () => void, ms: number) => unknown }).setTimeout
      if (later !== undefined) {
        later(() => {
          throw error
        }, 0)
      }
    }
  }
}

function toBuffer(data: Payload): ArrayBuffer {
  if (typeof data === 'string') return encodeUtf8(data)
  if (data instanceof ArrayBuffer) return data
  // A view over part of a larger buffer must not send the rest of it.
  if (data.byteOffset === 0 && data.byteLength === data.buffer.byteLength) {
    return data.buffer as ArrayBuffer
  }
  return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer
}

function stringify(value: unknown): string {
  const json = JSON.stringify(value)
  if (json === undefined) throw new TypeError('value cannot be represented as JSON')
  return json
}
