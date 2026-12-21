# librats for Swift (iOS and macOS)

A Swift package with an idiomatic API, `Librats`, over the librats C ABI. The C
ABI comes from `CLibrats`, an XCFramework built from the C++ core.

```swift
import Librats

var config = RatsNode.Configuration()
config.protocolName = "myapp/1.0"
config.dataDirectory = try FileManager.default
    .url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
    .appendingPathComponent("rats")

let node = try RatsNode(configuration: config, callbackQueue: .main)
try node.onPeerConnected { peer in print("connected", peer) }
try node.onMessage(channel: "chat") { peer, data in
    print(peer, String(decoding: data, as: UTF8.self))
}
try node.start()
try node.connect(host: "192.168.1.42", port: 8080)
try node.broadcast(Data("hello".utf8), on: "chat")
```

## Status

The wrapper covers the whole C ABI apart from BitTorrent, which the Apple build
leaves out (`RATS_BITTORRENT` is off). That includes the node itself,
messaging with live messages and path statistics, DHT, mDNS, peer exchange, port
mapping, hole punching, relays, pub/sub, JSON messages, file transfer, ping and
reconnection.

The Swift job of `.github/workflows/bindings.yml` builds the XCFramework and runs
the package's tests on the Mac (`swift test`, the macOS slice); `ios/test.sh` also
runs them on an iOS simulator. The tests run two nodes in one process (handshake
and echo, disconnect reason, JSON, a 512 KiB file transfer, pub/sub, misuse
errors, releasing a node inside its own handler). Nothing has run on a physical
device.

The core under it is not new. The C ABI is covered by
`tests/test_node_capi.cpp`, and an earlier spike already ran the same core on an
iOS simulator: Noise handshake and an encrypted echo, driven from Swift.

## Build and test

Run these on macOS with Xcode 16+ and CMake 3.25+, in a checkout that has the
`external/libdegitx` submodule (clone with `--recursive`, or run
`git submodule update --init`). The package needs iOS 16.3 or macOS 13.3 or newer:

```bash
ios/build-xcframework.sh      # -> ios/build/CLibrats.xcframework (device, simulator, macOS)
ios/test.sh                   # swift test on the Mac, then xcodebuild test on a simulator
```

`build-xcframework.sh --no-macos` skips the macOS slice. `--zip` also writes
`CLibrats.xcframework.zip` and prints its SwiftPM checksum, which is what a
release needs to publish the package with a remote `binaryTarget(url:checksum:)`.
Until a release does that, add the package by path: in Xcode use *File → Add
Package Dependencies → Add Local…* and pick `ios/`, or in another package write
`.package(path: "../librats/ios")`.

The core is linked **statically** into the app, so there is no dylib to sign or
embed. Each slice holds one archive: librats merged with the archives of
libdegitx (the library of primitives librats is built on, the `external/libdegitx`
submodule) that the slice's `rats.pc` lists. `ios/CMakeLists.txt` follows the same
rule as the Android module: it does not list the sources itself. It configures the
root `CMakeLists.txt` for the platform and includes it.

## Using it

**Order.** The configuration is fixed when the node is created. Enable
subsystems and register handlers next, then call `start()`. The library reads
its handler and subsystem tables from its I/O threads without a lock, so
`enable…` calls and node-level handlers throw `.alreadyStarted` once the node
runs. These work at any time: `subscribe`/`unsubscribe`, the JSON handlers, and
further `onMessage` handlers on a channel that already has one.

**Threading.** Every method can be called from any thread. Handlers run on the
`callbackQueue` given at `init`. The default is a private serial queue, so
events arrive in order and never hold up the network. Pass `.main` to update UI
directly. Pass `nil` to run handlers inline on the library's thread (an I/O
thread; file progress and completion on a thread of the node's pool): that has the
least latency, but such a handler must be short and must never block.

**Lifetime.** Releasing the node stops it and closes its connections. A handler
that captures the node keeps it alive, so capture it `weak`. The C ABI refuses
to stop or destroy a node from inside its own callback, because that would join
the thread running the callback. If the last reference goes away in an inline
handler, the wrapper notices and destroys the node from another thread instead.

**Errors.** Failures throw `RatsError`, whose `code` says what went wrong
(`.noSuchPeer`, `.notEnabled`, `.alreadyStarted`, …) and whose `message` is the
library's account of it, e.g. "listening on TCP 0.0.0.0:8080: address in use"
(also in `description`). Branch on `code`; `message` is for people and logs. Two operations return
`false` instead of throwing when there is nothing to try: `punch(_:)` and
`connectViaRelay(_:)`.

**Backpressure.** `send` copies the bytes and queues them. When you send in
bulk, check `isWritable(peer)` afterwards; `false` means stop until
`onPeerWritable`. A sender that ignores it gets the peer dropped with
`.slowConsumer`.

**Logging.** The library logs to stderr at `.info`. `RatsLibrary.setLogLevel`,
`setLogFile` and `setLogHandler` change that for the whole process; the handler
gets every record instead of stderr, on a queue of its own, for example to pass
it on to `os.Logger`.

## iOS constraints

These are platform facts rather than gaps in the port.

**Backgrounding.** iOS suspends an app a few seconds after it leaves the
foreground; its threads freeze and its sockets are torn down. A node cannot keep
connections in the background. Claiming an audio or VoIP background mode to keep
sockets alive is a common reason for App Store rejection. So stop the node when
the scene goes to the background and start it again on return. With a
`dataDirectory` the node keeps its id across restarts, and `enableReconnect`
redials the peers it had.

**Local discovery.** `enableMDNS()` uses raw multicast. On iOS 14+ that needs the
`com.apple.developer.networking.multicast` entitlement, which Apple grants on
request, plus `NSLocalNetworkUsageDescription` in Info.plist. A discovery
subsystem built on `NWBrowser`/`NWListener` would need only the usage string.
It is not written yet.

**NAT traversal.** UPnP and NAT-PMP need no entitlement, but most cellular
networks sit behind carrier-grade NAT, where port mapping is moot. On a phone,
hole punching and relays matter more. On iOS the default gateway comes from a
heuristic, because the iOS SDK has no `<net/route.h>` to read the routing table
with.

**Interoperability.** iOS, Android, Node.js, Python and C++ compile the same core
and speak the same wire protocol. Two things must match across platforms: the
`protocolName`, because it is bound into the Noise handshake and a mismatch fails
the handshake rather than giving a readable error, and the `security` mode.

## Layout

| Path | What it is |
|------|------------|
| `Package.swift` | the Swift package: `CLibrats` (binary) and `Librats` |
| `Sources/Librats/RatsNode.swift` | the node: lifecycle, peers, messaging, events |
| `Sources/Librats/Subsystems.swift` | discovery, NAT traversal, pub/sub, JSON, files, ping, reconnection |
| `Sources/Librats/Configuration.swift` | `RatsNode.Configuration` and its mapping to `rats_config_t` |
| `Sources/Librats/Types.swift`, `RatsError.swift`, `RatsLibrary.swift` | values, errors, process-wide settings |
| `Sources/Librats/Internal/Callbacks.swift` | how C callbacks reach Swift closures, and their lifetime |
| `Tests/LibratsTests/` | two-node tests over the loopback |
| `CMakeLists.txt`, `CLibrats/module.modulemap` | one Apple slice of the core, with the module map Swift imports |
| `build-xcframework.sh`, `test.sh` | build the XCFramework; run the tests |

React Native uses the same XCFramework: its pod links `CLibrats` and calls the
C++ headers inside it. See [`../react-native`](../react-native).
