# react-native-librats

React Native bindings for librats, built on [Nitro Modules](https://nitro.margelo.com).

```ts
import { RatsNode, decodeUtf8 } from 'react-native-librats'

const node = new RatsNode({ protocol: 'myapp/1.0', dataDir })

node.onPeerConnected((peerId) => console.log('connected', peerId))
node.onMessage('chat', (peerId, data) => console.log(peerId, decodeUtf8(data)))

node.start()
node.connect('192.168.1.42', 8080)
node.broadcast('chat', 'hello')            // a string is sent as UTF-8
```

## Status

The binding covers what the C ABI does, except BitTorrent and storage: the node
itself, messaging with live messages and path statistics, DHT, mDNS, peer
exchange, port mapping, hole punching, relays, pub/sub, JSON messages, file
transfer, ping and reconnection.

How far it has been checked:

- **Native code.** The C++ (`cpp/`) compiles without warnings under `-Wall -Wextra`
  against the headers Nitrogen 0.37 generates. It was also linked with Nitro's
  core and librats on a desktop host. There a harness ran two nodes through the
  Nitro types, with no JS involved: handshake and echo, a live message, JSON, a
  300 KB file transfer compared byte for byte, pub/sub, the disconnect reason,
  restarting a stopped node, and every misuse error.
- **JS layer.** The JS layer passes `tsc --strict`. Its listener fan-out,
  unsubscribing, auto-rejecting file offers, and UTF-8 handling have been tested
  against a fake native object.
- **Example app.** It typechecks, and Metro bundles it.
- **Not run on a phone.** This version has not been built into an app with Xcode or
  the NDK, and has not run on a simulator, an emulator or a device. The example app is the
  next step.

## Install

The package is not on npm yet. Install it from a checkout of this repository,
with its `external/libdegitx` submodule (clone with `--recursive`, or run
`git submodule update --init`):

```bash
cd react-native && npm install      # also runs Nitrogen (the `prepare` script)

# in your app
npm install <path-to-librats>/react-native react-native-nitro-modules
cd ios && pod install
```

It needs the New Architecture, which React Native turns on by default, iOS 16.3 or
newer, and on Android minSdk 24 and NDK r28 or newer. React Native's app template
still sets NDK r27: raise `ndkVersion` in the app's `android/build.gradle`.
Nitrogen's output (`nitrogen/generated/`) is not committed, so the `npm install`
inside `react-native/` has to come first. Both `pod install` and Gradle look for
that output.

**iOS.** The first `pod install` builds the librats core into
`CLibrats.xcframework` with [`../ios/build-xcframework.sh`](../ios), which takes a
few minutes. That step runs from the podspec itself rather than from
`prepare_command`, because CocoaPods skips `prepare_command` for a pod linked
from a local path. **Android.** Gradle builds the core from source for every ABI
in `reactNativeArchitectures`. For a debug loop, set that to one ABI in the
app's `gradle.properties`.

## The API

`RatsNode` is a TypeScript class over the native object. Every `on…` method and
`subscribe` returns an `Unsubscribe`, so listeners fit a `useEffect` cleanup:

```ts
useEffect(() => node.onPeerDisconnected((peerId, reason) => {
  if (reason === 'slow_consumer') console.warn('sending too fast for', peerId)
}), [node])
```

**What must come before `start()`.** The configuration is fixed when the node is
created. Before `start()` you must also call the `enable…()` methods, register
the *first* listener of each message channel, and register the first
`onPeerPath` listener. librats reads those tables from its I/O threads without a
lock, so they are fixed once the node runs, and the binding throws if you add one
later. Everything else works at any time: peer events, more listeners on an
existing channel, JSON types, topic subscriptions, file events.

**Why there is a JS layer at all.** librats wants one handler per event, and
calls it on its own threads. React wants listeners that come and go with
components. So the native side hands every event of a kind to a single sink,
and the JS side passes it to however many listeners exist at that moment. Each
event crosses to JS once, whatever the number of listeners, and removing a
listener never touches native state. If one listener throws, the others still
run; the error is rethrown on a later tick, so it still reaches React Native's
error handling.

**Threading.** Events reach your listeners on the JS thread, asynchronously: by
the time a listener runs, the native event has already moved on.

**Buffers.** Data is copied exactly once each way. Outbound, `send` hands the
`ArrayBuffer` straight to librats, which copies it into the peer's queue before
returning. Inbound, librats hands over a view into its receive buffer, which is
reused as soon as the handler returns, so the binding copies the bytes into an
`ArrayBuffer` that the listener owns.

**Text.** `send`, `broadcast` and `publish` accept a string and send it as UTF-8.
To turn received bytes back into text, use the exported `decodeUtf8`: Hermes has
`TextEncoder` but no `TextDecoder`. `decodeUtf8` replaces malformed input with
U+FFFD instead of throwing, because the bytes came from a peer.

**Backpressure.** `send()` returns `false` in two cases: the peer is gone, or
its queue is out of room. In the second case the message *was* queued, and
`false` asks you to pause until `onPeerWritable`. If the app keeps sending
anyway, the peer is dropped with `'slow_consumer'`.

## Lifecycle

A node owns sockets and threads. iOS suspends a backgrounded app and tears its
sockets down regardless of what the app does, and Android keeps them only under
a foreground service. Stop the node on background and start it on return. Its
subsystems and listeners carry over:

```ts
AppState.addEventListener('change', (state) => {
  if (state === 'active') node.start()
  else if (node.isRunning) node.stop()
})
```

Set `dataDir` to an app-writable path so the node keeps its id across restarts:
on iOS a directory inside the sandbox, on Android `filesDir`. `dispose()`
releases a node for good.

## Features

**Discovery and NAT traversal.** Enable each before `start()`:

| Call | What it does |
|------|--------------|
| `enableDht({ port?, discoveryKey? })` | Finds peers through the mainline DHT; the key defaults to the protocol. `setDhtKeys([...])` replaces the keys, also on a running node. |
| `enableMdns()` | Finds peers on the local network. On iOS 14+ it needs the multicast entitlement (see [`../ios`](../ios)). |
| `enablePeerExchange()` | Connected peers trade addresses, so one contact is enough to find the mesh. |
| `enablePortMapping({ upnp?, natpmp? })` | Asks the router to forward the listen port. Pointless behind cellular CGNAT. |
| `enableHolePunch({ serveRendezvous? })` | UDP hole punching through a shared peer; `punchPeer(id)` starts one. |
| `enableRelay({ serve? })` | Reaches a peer through a node both ends hold, still end-to-end encrypted; `connectViaRelay(id)` starts one. Leave `serve` off on a phone. |

**File transfer.** Files never cross into JS: the native side streams them by
path, so a large transfer costs the JS thread nothing beyond progress events.

```ts
node.enableFileTransfer({ tempDirectory: `${cacheDir}/rats` })   // required: "." is not writable
node.onFileOffer((offer) => node.acceptFile(offer.peerId, offer.transferId, `${docs}/${safeName(offer.name)}`))
node.onFileComplete(({ success, path }) => console.log(success ? `saved ${path}` : 'failed'))
node.start()
node.sendFile(peerId, `${docs}/photo.jpg`)
```

Answer every offer. While no `onFileOffer` listener is registered, the binding
rejects offers itself, so they do not occupy the sender until they time out.
`offer.name` and `offer.files[].relativePath` come from the peer: treat them as
untrusted. Transfer ids are exact JS numbers; they count up from 1 per sender.
A non-zero id from `sendFile` only means the file was readable. Watch
`onFileComplete` for the outcome.

**Pub/sub.** This is GossipSub: a bounded mesh per topic, plus lazy IHAVE/IWANT
repair. Delivery is best-effort and unordered. A subscribed publisher hears its
own messages, with `peerId` set to its own `localId`. A fresh subscription is
announced asynchronously, so a publish right after subscribing may reach nobody;
wait for `meshPeers(topic)` to name the peer you expect. Validators are not
exposed: a validator has to answer inline on an I/O thread, and JS can only run
on the JS thread.

**JSON.** `sendJson(peerId, type, value)` serialises `value` with
`JSON.stringify`; listeners from `onJson(type, ...)` receive it parsed.

**Logging.** `setLogLevel`, `setLogFile` and `setLogCallback` apply to every node
in the process. The callback gets each record on the JS thread instead of
logcat or stderr.

## Layout

| Path | What it is |
|------|------------|
| `src/specs/Native.nitro.ts` | the native interface; Nitrogen generates C++ from it |
| `src/RatsNode.ts`, `src/index.ts`, `src/utf8.ts` | the JS API |
| `cpp/HybridNativeNode.{hpp,cpp}` | the one C++ implementation, shared by iOS and Android |
| `cpp/HybridNativeLibrary.{hpp,cpp}` | process-wide settings: log level, file and callback, version |
| `LibratsRN.podspec` | iOS: links `CLibrats.xcframework` from [`../ios`](../ios) |
| `android/` | Android: builds the core with the root CMake, plus the `ReactPackage` autolinking needs |
| `example/` | a test app: two nodes in one process, three buttons |

The C++ calls the C++ `Node` API directly rather than the C ABI. Nitro is a C++
consumer with no FFI boundary to cross, so going through C would only add hex
formatting and extra copies.

After changing the spec, run `npm run nitrogen`, then **run `pod install` again**
and re-sync Gradle. CocoaPods copies the generated headers at install time, so a
new type in the spec fails the iOS build with "file not found" until the pod is
reinstalled.

## Things that cost a build to find

- **Enum names must not collide with macros.** Nitro turns a string union into a
  C++ enum named in capitals, so `'debug'` and `'error'` would become `DEBUG`
  (defined by CocoaPods in Debug builds) and `ERROR`. That is why the log level
  is a plain string. Windows headers define `DUPLICATE`, which is why the close
  reason is called `'duplicate_connection'`.
- **A Nitro module still needs a `ReactPackage` on Android.** Autolinking skips
  a dependency without one, with no error. `LibratsRNPackage.kt` is that class.
  It is also where `LibratsRNOnLoad.initializeNative()` gets called, which
  nothing else does.
- **Resolve symlinks before walking up a path.** An app reaches this package
  through a link (`node_modules/react-native-librats -> ..`). Both
  `android/CMakeLists.txt` and the podspec take the real path before looking for
  the repository root; otherwise they would land in `node_modules`.
- **Do not add the XCFramework's headers to `HEADER_SEARCH_PATHS`.** CocoaPods
  already adds the slice being built. Naming both slices yourself puts two copies
  of the module map in scope.
- **Android blocks netlink for apps.** SELinux denies `bind` on a netlink route
  socket for `untrusted_app`. librats logs this and falls back to polling for
  network changes, so the `avc: denied` line in logcat is expected. Logs go to
  logcat under the tag `librats`, each line starting with its category
  (`rats.node`, `rats.network`, `rats.noise`, …).
