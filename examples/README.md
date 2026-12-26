# librats examples

Small, self-contained programs that each demonstrate one capability of the
library, built directly on the public `Node` API.

## Building

Examples are **off by default**. Enable them with `-DRATS_BUILD_EXAMPLES=ON`
when configuring the main project:

```bash
cmake -B build -DRATS_BUILD_EXAMPLES=ON
cmake --build build -j
```

The BitTorrent example additionally needs `-DRATS_BITTORRENT=ON`.

Binaries land in `build/bin/examples/`. They can also be built standalone
against a source checkout:

```bash
cmake -S examples -B build-examples
cmake --build build-examples -j
```

## The examples

| Binary        | Source                        | Shows |
|---------------|-------------------------------|-------|
| `chat`        | `01_chat.cpp`                 | A bare `Node`: encrypted transport + raw channel messaging, manual dialing. |
| `pubsub`      | `02_pubsub.cpp`               | The `PubSub` (GossipSub) subsystem — topic mesh that relays across hops. |
| `typed_messaging` | `03_typed_messaging.cpp`  | `MessageJson` typed JSON messages, keyed by the authenticated sender. |
| `file_transfer` | `04_file_transfer.cpp`      | `FileTransfer` — streaming a file with a SHA-256 integrity check + progress. |
| `dht_discovery` | `05_dht_discovery.cpp`      | `DhtDiscovery` — automatic peer discovery over the Kademlia DHT. |
| `bittorrent_download` | `06_bittorrent_download.cpp` | Downloading a magnet link (requires `RATS_BITTORRENT`). |
| `backpressure` | `07_backpressure.cpp`        | Streaming flat out without being dropped: `send()`'s return value, `on_peer_writable`, and what ignoring them costs. |
| `full_chat`   | `08_full_chat.cpp`            | "Batteries-included" chat: DHT + mDNS + PEX discovery, the full NAT ladder (port mapping → hole punching → relay), reconnection, ping, and pub/sub — peers find each other with no addresses typed in, from behind a router. |
| `c_chat`      | `09_c_chat.c`                 | The first chat in plain C, over the C API (`rats.h`): the order of calls, callbacks, errors. |
| `live_messages` | `10_live_messages.cpp`      | Messages with a lifetime, as for video: on a path too narrow for them, late ones are dropped and the rest stay on time. |
| `custom_subsystem` | `11_custom_subsystem.cpp` | A `Subsystem` of your own, with its own message type, attached like the built-in ones. |

Each source file's header comment documents its command-line usage; the program is
named after the file, without the number. A typical
two-node run:

```bash
./build/bin/examples/chat 9000                 # terminal 1 (listener)
./build/bin/examples/chat 9001 127.0.0.1 9000  # terminal 2 (dials the first)
```

For a fuller, interactive application wiring up every subsystem at once, see the
`rats-client` reference binary (`src/main.cpp`), built by default
(`RATS_BUILD_CLIENT=ON`).
