export const REPO = 'https://github.com/librats/librats'
export const RELEASE = __RELEASE__

export const file = (path: string) => `${REPO}/blob/master/${path}`
export const dir = (path: string) => `${REPO}/tree/master/${path}`

/** A release asset, or the releases page when the build does not know the version. */
export const asset = (name: string, ext: string) =>
  RELEASE ? `${REPO}/releases/download/${RELEASE}/${name}-${RELEASE}.${ext}` : `${REPO}/releases/latest`

export const INSTALL = [
  { id: 'npm', command: 'npm install librats' },
  { id: 'pip', command: 'pip install librats' },
  { id: 'cargo', command: 'cargo add librats' },
  { id: 'vcpkg', command: 'vcpkg install librats' },
  { id: 'conan', command: `conan install --requires=librats/4.0.0 --build=missing` },
] as const

export type Subsystem = {
  name: string
  header: string
  args?: string
  text: string
  flag?: string
}

/** Attach order matters in one place: Bittorrent goes after DhtDiscovery. */
export const SUBSYSTEMS: { group: string; items: Subsystem[] }[] = [
  {
    group: 'Find peers',
    items: [
      {
        name: 'DhtDiscovery',
        header: 'subsystems/dht_discovery.h',
        args: 'DhtDiscovery::Config{}',
        text: 'Finds peers across the internet through the BitTorrent Mainline DHT, over IPv4 and IPv6.',
      },
      {
        name: 'MdnsDiscovery',
        header: 'subsystems/mdns_discovery.h',
        text: 'Finds peers on the same local network. Nothing to configure.',
      },
      {
        name: 'PeerExchange',
        header: 'subsystems/peer_exchange.h',
        text: 'Peers tell each other who they know, so one contact is enough to find the rest.',
      },
      {
        name: 'ReconnectionService',
        header: 'subsystems/reconnection.h',
        text: 'Dials dropped peers again with exponential backoff, and remembers them on disk.',
      },
    ],
  },
  {
    group: 'Get through NATs',
    items: [
      {
        name: 'PortMappingService',
        header: 'subsystems/port_mapping_service.h',
        text: 'Asks the router to forward the port, over UPnP and NAT-PMP at once.',
      },
      {
        name: 'HolePunch',
        header: 'subsystems/hole_punch.h',
        text: 'Two peers behind NATs dial each other at the same instant. No STUN server needed.',
      },
      {
        name: 'Relay',
        header: 'subsystems/relay.h',
        text: 'Carries the connection through a shared peer that sees only ciphertext.',
      },
    ],
  },
  {
    group: 'Exchange data',
    items: [
      {
        name: 'PubSub',
        header: 'subsystems/pubsub.h',
        text: 'GossipSub topics. Messages reach every subscriber, even several hops away.',
      },
      {
        name: 'MessageJson',
        header: 'subsystems/message_json.h',
        text: 'Typed JSON messages from an authenticated sender.',
      },
      {
        name: 'FileTransfer',
        header: 'subsystems/file_transfer.h',
        args: '"./downloads"',
        text: 'Files and whole directories, SHA-256 checked. Pause, resume and cancel from either side.',
      },
      {
        name: 'StorageManager',
        header: 'storage/storage.h',
        text: 'A key-value store that keeps itself in sync between peers.',
        flag: 'RATS_STORAGE',
      },
    ],
  },
  {
    group: 'And also',
    items: [
      {
        name: 'PingService',
        header: 'subsystems/ping_service.h',
        text: 'Checks that peers are alive and measures the round trip to each.',
      },
      {
        name: 'Bittorrent',
        header: 'subsystems/bittorrent.h',
        text: 'A BitTorrent client that shares the DHT of the node: magnets and .torrent files.',
        flag: 'RATS_BITTORRENT',
      },
    ],
  },
]

export type Support = 'full' | 'dev'

export const PLATFORMS: { name: string; icon: string; build: string; support: Support; note?: string }[] = [
  { name: 'Windows', icon: 'windows', build: 'Visual Studio 2022 17.14+, x64 and ARM64', support: 'full', note: 'MinGW-w64 with GCC 14+ also builds and passes the tests, outside CI' },
  { name: 'Linux', icon: 'linux', build: 'GCC 14+ or Clang 19+, x64 and ARM64', support: 'full' },
  { name: 'macOS 13.3+', icon: 'apple', build: 'Xcode 16+', support: 'full' },
  { name: 'Android 7+', icon: 'android', build: 'NDK r28+, API level 24', support: 'full' },
  { name: 'iOS 16.3+', icon: 'apple', build: 'Xcode 16+ with CMake', support: 'dev' },
]

export const LANGUAGES: { name: string; icon: string; path: string; how: string; support: Support }[] = [
  { name: 'C and C++', icon: 'cpp', path: 'src/librats', how: 'The whole library in C++20, and a plain C API that the other bindings build on', support: 'full' },
  { name: 'Node.js', icon: 'node', path: 'nodejs', how: 'Native addon with TypeScript definitions, on npm', support: 'full' },
  { name: 'Python', icon: 'python', path: 'python', how: 'Compiled wheels on PyPI, nothing to build', support: 'full' },
  { name: 'Java, Android', icon: 'java', path: 'android', how: 'Java API over JNI, as an AAR with every release', support: 'full' },
  { name: 'Rust', icon: 'rust', path: 'rust', how: 'Safe crate on crates.io, covering the whole C API', support: 'full' },
  { name: 'React Native', icon: 'react', path: 'react-native', how: 'One Nitro module for iOS and Android, not yet run on a device', support: 'dev' },
  { name: 'Swift', icon: 'swift', path: 'ios', how: 'Swift package over an XCFramework of the core', support: 'dev' },
]
