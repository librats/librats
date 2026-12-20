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
 * Log level of every node in the process; 'info' by default. The log goes to
 * logcat on Android and to stderr on iOS, so 'warn' suits a release build.
 */
export function setLogLevel(level: LogLevel): void {
  nativeLibrary().setLogLevel(level)
}

/** Also write the library's logs to `path`; undefined stops it. */
export function setLogFile(path?: string): void {
  nativeLibrary().setLogFile(path)
}

export type LogHandler = (level: LogLevel, category: string, message: string) => void

/**
 * Hand every log record to `handler` instead of the console; undefined goes back
 * to the console. `category` is "rats.<module>" and `message` one line of text.
 * One handler for the process: a second call replaces the first.
 */
export function setLogCallback(handler?: LogHandler): void {
  nativeLibrary().setLogCallback(handler as ((level: string, category: string, message: string) => void) | undefined)
}

/** Library version with the build number, e.g. "2.3.7.884". */
export function libraryVersion(): string {
  return nativeLibrary().version
}
