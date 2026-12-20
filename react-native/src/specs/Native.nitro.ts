// The native half of react-native-librats: what Nitrogen generates C++ from.
//
// Apps do not use these objects directly -- `RatsNode` in ../RatsNode.ts wraps
// them. The split is deliberate: librats wants its event handlers registered
// once, before start(), and calls them on reactor threads; React wants listeners
// that come and go with components. So the native side hands every event of a
// kind to ONE sink (an async Nitro callback, scheduled onto the JS thread), and
// the JS wrapper fans it out to however many listeners exist right now. One
// crossing per event, whatever the number of listeners, and removing a listener
// never touches native state.
import type { HybridObject } from 'react-native-nitro-modules'

// ─── enumerations ───────────────────────────────────────────────────────────

/** A wire a dial can use. Both carry the same protocol under the same encrypted handshake. */
export type Transport = 'udp' | 'tcp'

/** What a connected peer's link runs on: a wire, or carried through another peer. */
export type PeerTransport = 'udp' | 'tcp' | 'relay'

export type Security = 'noise' | 'plaintext'

/** Congestion controller of every UDP connection; TCP is the kernel's. */
export type CongestionControl = 'bbr' | 'reno'

/** Who dialed. 'outbound' means this node did. */
export type PeerDirection = 'outbound' | 'inbound'

/**
 * What the mesh has shown about this node's NAT. 'endpoint_dependent'
 * (symmetric NAT) means hole punching cannot work from here.
 */
export type NatMapping = 'unknown' | 'open' | 'endpoint_independent' | 'endpoint_dependent'

/**
 * Why a peer connection ended. 'slow_consumer' is the one the app causes: it
 * kept sending past the peer's queue limit (see `peerWritable()`), and
 * redialing without slowing down repeats it. 'local' is this node's own
 * `disconnect()`.
 */
export type CloseReason =
  | 'local'
  | 'peer_closed'
  | 'peer_reset'
  | 'connect_failed'
  | 'handshake_failed'
  | 'protocol_error'
  | 'slow_consumer'
  | 'shutdown'
  | 'duplicate_connection'
  | 'peer_limit'
  | 'idle_timeout'
  | 'dial_superseded'

export type TransferDirection = 'sending' | 'receiving'

export type TransferStatus = 'pending' | 'active' | 'paused' | 'completed' | 'failed' | 'cancelled'

// ─── configuration ──────────────────────────────────────────────────────────

/** Node configuration. Every field is optional and falls back to the library default. */
export interface NodeConfig {
  /**
   * Application id bound into the Noise handshake. Nodes whose protocol differs
   * cannot connect, so every platform of one app must use the same string --
   * define it once in shared JS. Default "librats/1.0".
   */
  protocol?: string
  /**
   * Directory for persistent state: the keypair (so the peer id survives
   * restarts), the DHT routing table, the reconnect list. Pass an app-writable
   * path -- iOS: inside the sandbox (Application Support); Android: filesDir.
   * Unset: a new identity every run.
   */
  dataDir?: string
  /** Default 'noise'. 'plaintext' sends everything in the clear; for testing. */
  security?: Security

  /** Port both transports listen on. Default 0, an ephemeral one. */
  listenPort?: number
  /** Default "::", every interface over IPv6 and IPv4. */
  bindAddress?: string
  /** Only dial out; accept no inbound connections. */
  dialOnly?: boolean
  /** Cap on established peers, enforced on inbound. Default 0, unlimited. */
  maxPeers?: number

  /** Transports to run. Default both; an empty list is refused. */
  transports?: Transport[]
  /** Tried first by a dial; must be among `transports`. Default 'udp' when it runs. */
  preferredTransport?: Transport
  /**
   * How long the preferred transport dials alone before the other is raced.
   * Default 1200; -1 never races.
   */
  transportFallbackMs?: number

  /**
   * Bytes a peer's send queue may hold before a sender that keeps going has the
   * peer dropped ('slow_consumer'). `peerWritable()` turns false at a quarter of
   * it. Not a message size limit. Default 8 MiB.
   */
  sendQueueLimit?: number
  /**
   * How often each peer's path is sampled for `pathStats()`. Default: only while
   * an `onPeerPath` listener exists, then every 100 ms.
   */
  pathSampleMs?: number

  /** Default 'bbr', which holds its rate through loss that is not congestion. */
  congestionControl?: CongestionControl
  /** Ceiling of one UDP connection's flow-control window. Default 16 MiB. */
  udpReceiveWindow?: number
  /** Bytes all UDP connections together may hold out of order. Default 64 MiB. */
  udpReceiveBudget?: number
  /** Kernel segmentation offload where the OS has it. Default true. */
  udpOffload?: boolean
  /**
   * Silence after which a UDP connection is closed as lost ('idle_timeout');
   * keep-alives go out four times within it. Shorter notices a vanished peer
   * sooner, longer wakes the radio less. Default 45000.
   */
  udpIdleTimeoutMs?: number

  /** I/O threads. Default 1, plenty for a phone. */
  reactorThreads?: number
  /** Watch for interface changes (Wi-Fi to cellular and back). Default true. */
  networkMonitor?: boolean
}

/** Configuration of `enableFileTransfer()`. */
export interface FileTransferConfig {
  /**
   * Where partial downloads wait until their SHA-256 checks out and they move
   * into place. Required: the library default is the process working
   * directory, which neither mobile platform lets an app write. Use a cache
   * directory.
   */
  tempDirectory: string
  /** Payload bytes per chunk. Default 65536. */
  chunkSize?: number
  /** Un-acknowledged bytes in flight per transfer. Default 4 MiB. */
  windowBytes?: number
  /** Abort an active transfer idle this long. Default 60. */
  transferTimeoutSecs?: number
  /** Drop an offer nobody answered after this long. Default 300. */
  offerTimeoutSecs?: number
}

/** GossipSub tuning; the defaults mirror the libp2p reference and suit small-to-medium meshes. */
export interface PubSubConfig {
  /** D, the desired mesh degree per topic. Default 6. */
  meshTarget?: number
  /** D_low: graft more peers below it. Default 4. */
  meshLow?: number
  /** D_high: prune peers above it. Default 12. */
  meshHigh?: number
  /** Peers a message goes to on a topic this node is not subscribed to. Default 6. */
  fanoutSize?: number
  /** D_lazy: peers sent IHAVE per heartbeat per topic. Default 6. */
  gossipFactor?: number
  /** Mesh maintenance and gossip cadence. Default 1000. */
  heartbeatIntervalMs?: number
}

// ─── values ─────────────────────────────────────────────────────────────────

/** A connected peer as this node sees it. */
export interface PeerInfo {
  transport: PeerTransport
  /** Transports the peer says it accepts; empty if it did not say. */
  transports: Transport[]
  direction: PeerDirection
  /** Where the peer can be dialed, "ip:port" or "[ip]:port". Empty until known. */
  addresses: string[]
}

/**
 * What the transport knows about the path to one peer, for a sender that sizes
 * its output to it (a live encoder). Rates are bits per second; a new message
 * waits behind `queuedBytes`, about `queuedBytes * 8 / bandwidthBps` seconds.
 * Over TCP the path figures exist on Linux (so Android) only; on iOS TCP and over
 * a relay only `queuedBytes` and the live counters are filled.
 */
export interface PathStats {
  bandwidthBps: number
  /** The sender was not filling the path, so `bandwidthBps` is a floor. */
  appLimited: boolean
  pacingBps: number
  srttUs: number
  minRttUs: number
  queuedBytes: number
  bytesInFlight: number
  /** Share of bytes lost over the last interval, 0..1. */
  loss: number
  bytesDelivered: number
  bytesLost: number
  liveSent: number
  liveExpired: number
  liveRepairBytes: number
}

export type PeerEventKind = 'connected' | 'disconnected' | 'dial_failed' | 'writable'

/** One peer event; the native side hands every kind to one sink, in order. */
export interface PeerEvent {
  kind: PeerEventKind
  /** Empty for 'dial_failed'. */
  peerId: string
  /** Set for 'disconnected'. */
  reason?: CloseReason
  /** "ip:port", set for 'dial_failed'. */
  address?: string
}

/** One file inside a transfer; a single-file transfer has exactly one. */
export interface FileEntry {
  /** POSIX path relative to the transfer root. Untrusted: it comes from the peer. */
  relativePath: string
  size: number
}

/**
 * An incoming transfer waiting for an answer. Answer every offer with
 * `acceptFile()` or `rejectFile()`: an ignored one occupies the sender until it
 * times out. `name` and `files[].relativePath` come from the peer -- the library
 * checks them against traversal before writing, but sanitise them yourself
 * before building a path or a label out of them.
 */
export interface FileOffer {
  peerId: string
  transferId: number
  name: string
  /** Total bytes across all files. */
  size: number
  isDirectory: boolean
  files: FileEntry[]
}

/** A progress snapshot, for transfers in both directions. */
export interface FileProgress {
  transferId: number
  peerId: string
  direction: TransferDirection
  status: TransferStatus
  bytesTransferred: number
  totalBytes: number
  filesCompleted: number
  totalFiles: number
  /** 0..100. */
  percent: number
  /** Recent smoothed throughput, bytes/s. */
  rateBps: number
  /** Time to completion at the recent rate; 0 when unknown. */
  etaMs: number
}

/** A transfer that finished, either way. Check `success`. */
export interface FileCompletion {
  transferId: number
  peerId: string
  success: boolean
  /** The destination on the receiving side, the source on the sending side. */
  path: string
}

/** Counters since the node started. */
export interface TransferStats {
  bytesSent: number
  bytesReceived: number
  completed: number
  failed: number
}

// ─── the hybrid objects ─────────────────────────────────────────────────────

/**
 * One librats node. Methods throw on misuse (an invalid peer id, a subsystem
 * that was not enabled, an enable after start) rather than returning codes.
 */
export interface NativeNode extends HybridObject<{ ios: 'c++'; android: 'c++' }> {
  /** Build the node. Exactly once, before anything else. */
  configure(config: NodeConfig): void
  /** Throws when the listen port cannot be bound. */
  start(): void
  stop(): void
  readonly isRunning: boolean

  readonly localId: string
  readonly protocol: string
  readonly listenPort: number
  readonly transports: Transport[]
  readonly natMapping: NatMapping
  observedAddresses(): string[]

  connect(host: string, port: number): void
  disconnect(peerId: string): boolean
  readonly peerCount: number
  peerIds(): string[]
  peerInfo(peerId: string): PeerInfo | undefined
  maxPeers: number

  /** lifetimeMs 0: reliable. False: the peer is gone, or out of room (see peerWritable). */
  send(peerId: string, channel: string, data: ArrayBuffer, lifetimeMs: number): boolean
  broadcast(channel: string, data: ArrayBuffer, lifetimeMs: number): boolean
  peerWritable(peerId: string): boolean
  pathStats(peerId: string): PathStats | undefined

  // — sinks: one each, set by the JS wrapper, before start —
  listenPeerEvents(sink: (event: PeerEvent) => void): void
  listenChannel(channel: string, sink: (peerId: string, channel: string, data: ArrayBuffer) => void): void
  listenPeerPath(sink: (peerId: string, stats: PathStats) => void): void

  // — discovery and NAT traversal (enable before start) —
  enableDht(port: number, discoveryKey: string | undefined): void
  dhtSetKeys(keys: string[]): void
  enableMdns(): void
  enablePeerExchange(): void
  enablePortMapping(upnp: boolean, natpmp: boolean): void
  enableHolePunch(serveRendezvous: boolean): void
  punchPeer(peerId: string): boolean
  enableRelay(serve: boolean): void
  connectViaRelay(peerId: string): boolean

  // — JSON messaging: types may be watched and unwatched on a running node —
  enableJson(): void
  watchJson(type: string, sink: (peerId: string, type: string, json: string) => void): void
  unwatchJson(type: string): void
  sendJson(peerId: string, type: string, json: string): boolean
  broadcastJson(type: string, json: string): void

  // — file transfer —
  enableFileTransfer(
    config: FileTransferConfig,
    onOffer: (offer: FileOffer) => void,
    onProgress: (progress: FileProgress) => void,
    onComplete: (completion: FileCompletion) => void
  ): void
  sendFile(peerId: string, path: string): number
  sendDirectory(peerId: string, path: string): number
  acceptFile(peerId: string, transferId: number, destPath: string): void
  rejectFile(peerId: string, transferId: number): void
  pauseTransfer(peerId: string, transferId: number): boolean
  resumeTransfer(peerId: string, transferId: number): boolean
  cancelTransfer(peerId: string, transferId: number): boolean
  transferStats(): TransferStats

  // — pub/sub: subscribe and unsubscribe work on a running node —
  enablePubSub(config: PubSubConfig | undefined): void
  subscribe(topic: string, sink: (peerId: string, topic: string, data: ArrayBuffer) => void): void
  unsubscribe(topic: string): void
  publish(topic: string, data: ArrayBuffer): void
  topicPeers(topic: string): string[]
  meshPeers(topic: string): string[]

  // — ping and reconnection —
  enablePing(): void
  peerRttMs(peerId: string): number | undefined
  /** lostForMs 0: redial dropped peers; > 0: also peers lost without a close, for that long. */
  enableReconnect(lostForMs: number): void
  addReconnect(host: string, port: number): void
  removeReconnect(host: string, port: number): void
}

/** Process-wide: the library, not a node. */
export interface NativeLibrary extends HybridObject<{ ios: 'c++'; android: 'c++' }> {
  /**
   * 'debug' | 'info' | 'warn' | 'error'. A string, not a union: Nitro would name
   * the enumerators DEBUG and ERROR, which are macros in debug iOS builds and on
   * Windows.
   */
  setLogLevel(level: string): void
  setLogFile(path: string | undefined): void
  /** undefined: back to the console. */
  setLogCallback(
    sink: ((level: string, category: string, message: string) => void) | undefined
  ): void
  readonly version: string
}
