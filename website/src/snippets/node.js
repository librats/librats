const { RatsNode } = require('librats')

// Only nodes with the same protocol string can connect to each other.
const node = new RatsNode({ protocol: 'my-chat/1.0', dataDir: './state' })

node.enableMdns()   // find peers on the local network
node.enableDht()    // and across the internet
node.enableJson()   // messages are plain objects

node.onPeerConnected((peerId) => console.log('connected', peerId.slice(0, 8)))
node.onJson('say', (peerId, msg) => {
  // Anything can arrive from a peer, so check it before using it.
  if (typeof msg?.text === 'string') console.log(peerId.slice(0, 8), msg.text)
})

node.start()
console.log('listening on port', node.listenPort)

process.stdin.on('data', (line) => {
  node.broadcastJson('say', { text: line.toString().trim() })
})
