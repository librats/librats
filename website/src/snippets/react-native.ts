import { AppState } from 'react-native'
import { RatsNode, decodeUtf8 } from 'react-native-librats'

// One C++ implementation drives both iOS and Android. `protocol` is bound
// into the Noise handshake, so it must be identical on every platform.
const node = new RatsNode({
  listenPort: 8080,
  protocol: 'myapp/1.0',
  dataDir: appWritablePath,   // keeps a stable identity across restarts
})

// Every on…() returns an unsubscribe function, so it fits a useEffect cleanup.
node.onPeerConnected((peerId) => console.log('connected', peerId))
node.onMessage('chat', (peerId, data) => {
  console.log(peerId, decodeUtf8(data))   // Hermes has no TextDecoder
})

node.start()
node.connect('192.168.1.42', 8080)
node.broadcast('chat', 'hello from React Native')   // strings go as UTF-8

// A node owns live sockets and threads, and iOS tears them down when the
// app suspends. Stop on background, start on resume.
AppState.addEventListener('change', (state) => {
  if (state === 'active') node.start()
  else if (node.isRunning) node.stop()
})
