// The librats peer of the cross-library benchmark, from Node.js. See ../../README.md
// for the contract every peer implements. LIBRATS_NODE names the built package
// (default: this checkout's nodejs/).
const path = require('node:path')
const { createInterface } = require('node:readline')
const { RatsNode, setLogLevel } = require(process.env.LIBRATS_NODE || path.join(__dirname, '../../../../nodejs'))

setLogLevel('error')   // a log line per connection is not what is being measured

const args = { transport: 'tcp' }
for (let i = 3; i + 1 < process.argv.length; i += 2) args[process.argv[i].slice(2)] = process.argv[i + 1]
const num = (key, fallback) => (args[key] === undefined ? fallback : Number(args[key]))

const waiting = []
let lines = 0
const input = createInterface({ input: process.stdin })
input.on('line', () => { const w = waiting.shift(); w ? w() : lines++ })
input.on('close', () => process.exit(0))
const waitLine = () => (lines > 0 ? (lines--, Promise.resolve()) : new Promise(resolve => waiting.push(resolve)))

const node = listen => new RatsNode({
  dialOnly: !listen,
  bindAddress: '127.0.0.1',
  protocol: 'cross-bench/1',
  transports: [args.transport],
  networkMonitor: listen
})
const port = () => Number(args.addr.slice(args.addr.lastIndexOf(':') + 1))

/** Start a client; resolves with [node, peerId] once the listener is connected. */
function open (onMessage) {
  const n = node(false)
  return new Promise(resolve => {
    n.onPeerConnected(id => resolve([n, id]))
    n.on('b', onMessage)
    n.start()
    n.connect('127.0.0.1', port())
  })
}

const modes = {
  async listen () {
    const n = node(true)
    const states = new Map()
    n.on('b', (from, m) => {
      if (m[0] === 0x50) { n.send(from, 'b', m); return }
      if (m[0] === 0x53) {
        states.set(from, { bytes: 0, acked: 0, first: 0n, total: Number(m.readBigUInt64LE(1)), every: m.readUInt32LE(9) })
        return
      }
      const rx = states.get(from)
      if (rx.bytes === 0) rx.first = process.hrtime.bigint()
      rx.bytes += m.length
      if (rx.bytes - rx.acked >= rx.every || (rx.total > 0 && rx.bytes >= rx.total)) {
        rx.acked = rx.bytes
        const ack = Buffer.alloc(17)
        ack[0] = 0x41
        ack.writeBigUInt64LE(BigInt(rx.bytes), 1)
        ack.writeBigUInt64LE(process.hrtime.bigint() - rx.first, 9)
        n.send(from, 'b', ack)
      }
    })
    n.start()
    console.log(`READY 127.0.0.1:${n.listenPort}`)
    for (let i = 0; i < 2; i++) { // SETTLE: collect the garbage, so that what is left is what is in use
      await waitLine()
      globalThis.gc()
      console.log('SETTLED')
    }
    await waitLine()
  },
  async dial () {
    const count = num('peers', 100)
    let up = 0
    let all
    const connected = new Promise(resolve => { all = resolve })
    const nodes = Array.from({ length: count }, () => {
      const n = node(false)
      n.onPeerConnected(() => { if (++up === count) all() })
      n.start()
      return n
    })
    console.log('PREPARED')
    await waitLine()
    const t0 = performance.now()
    for (const n of nodes) n.connect('127.0.0.1', port())
    await Promise.race([connected, new Promise(resolve => setTimeout(resolve, 20000))])
    console.log(`RESULT ${JSON.stringify({ connected: up, ms: performance.now() - t0 })}`)
    await waitLine()
  },
  async rtt () {
    const count = num('count', 5000)
    const msg = Buffer.alloc(num('size', 64), 0x50)
    const us = []
    let t0
    let done
    const finished = new Promise(resolve => { done = resolve })
    const [n, peer] = await open((from) => {
      us.push(Number(process.hrtime.bigint() - t0) / 1000)
      if (us.length === count) return done()
      t0 = process.hrtime.bigint()
      n.send(from, 'b', msg)
    })
    console.log('PREPARED')
    await waitLine()
    t0 = process.hrtime.bigint()
    n.send(peer, 'b', msg)
    await finished
    us.sort((a, b) => a - b)
    console.log(`RESULT ${JSON.stringify({ p50_us: us[count >> 1], p99_us: us[Math.floor(count * 0.99)] })}`)
    await waitLine()
  },
  async stream () {
    const size = num('frame', 65536)
    const credit = num('credit', 4 << 20)
    const seconds = num('seconds', 0)
    const total = seconds ? Infinity : Math.floor(num('bytes', 2 ** 30) / size) * size
    let acked = 0; let rxNs = 0; let wake = () => {}
    const [n, peer] = await open((from, m) => {
      acked = Number(m.readBigUInt64LE(1))
      rxNs = Number(m.readBigUInt64LE(9))
      wake()
    })
    console.log('PREPARED')
    await waitLine()
    const start = Buffer.alloc(13)
    start[0] = 0x53
    start.writeBigUInt64LE(BigInt(seconds ? 0 : total), 1)
    start.writeUInt32LE(num('ack', 256 << 10), 9)
    n.send(peer, 'b', start)
    let expired = false
    setTimeout(() => { expired = true; wake() }, (seconds || 120) * 1000)
    const msg = Buffer.alloc(size, 0x44)
    const news = () => new Promise(resolve => { wake = resolve })
    for (let sent = 0; sent < total && !expired; sent += size) {
      while (sent + size - acked > credit && !expired) await news()
      n.send(peer, 'b', msg)
    }
    while (!seconds && acked < total && !expired) await news()
    console.log(`RESULT ${JSON.stringify({ bytes: acked, seconds: seconds || rxNs * 1e-9 })}`)
    await waitLine()
  }
}
modes[process.argv[2]]().then(() => process.exit(0))
