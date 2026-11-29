import { NitroModules } from 'react-native-nitro-modules'
import { RatsNode } from './RatsNode'
import type { NativeLibrary, NodeConfig } from './specs/Native.nitro'

export { RatsNode } from './RatsNode'
export type { JsonListener, MessageListener, Payload, SendOptions, TopicListener, Unsubscribe } from './RatsNode'
export { decodeUtf8, encodeUtf8 } from './utf8'
export type {
  CloseReason,
  CongestionControl,
  FileCompletion,
  FileEntry,
  FileOffer,
  FileProgress,
  FileTransferConfig,
  NatMapping,
  NodeConfig,
  PathStats,
  PeerDirection,
  PeerInfo,
  PeerTransport,
  PubSubConfig,
  Security,
  TransferDirection,
  TransferStats,
  TransferStatus,
  Transport,
} from './specs/Native.nitro'

/** `new RatsNode(config)`. */
export function createNode(config?: NodeConfig): RatsNode {
  return new RatsNode(config)
}

// ─── process-wide ───────────────────────────────────────────────────────────

export type LogLevel = 'debug' | 'info' | 'warn' | 'error'

let library: NativeLibrary | undefined
function nativeLibrary(): NativeLibrary {
  library ??= NitroModules.createHybridObject<NativeLibrary>('NativeLibrary')
  return library
}

/**
 * Log level of every node in the process; 'info' by default. On Android each
 * line also goes to logcat (tagged by module), so 'warn' suits a release build.
 */
export function setLogLevel(level: LogLevel): void {
  nativeLibrary().setLogLevel(level)
}

/** Also write the library's logs to `path`; undefined stops it. */
export function setLogFile(path?: string): void {
  nativeLibrary().setLogFile(path)
}

/** Library version with the build number, e.g. "2.3.7.884". */
export function libraryVersion(): string {
  return nativeLibrary().version
}
