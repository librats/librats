// The js-libp2p peer of the cross-library benchmark. See ../../README.md for the
// contract every peer implements.
//
// send(bytes) does not promise one 'message' event per call, so each message is
// length-prefixed. By default every message is one send(); --batch 1 joins those the
// window has room for into sends of up to 64 KiB.
import { createInterface } from 'node:readline'
import { noise } from '@libp2p/noise'
import { yamux } from '@libp2p/yamux'
import { tcp } from '@libp2p/tcp'
import { multiaddr } from '@multiformats/multiaddr'
import { createLibp2p } from 'libp2p'

const PROTO = '/cross-bench/1'
const args = { transport: 'tcp' }
for (let i = 3; i + 1 < process.argv.length; i += 2) args[process.argv[i].slice(2)] = process.argv[i + 1]
const num = (key, fallback) => (args[key] === undefined ? fallback : Number(args[key]))
if (args.transport !== 'tcp') throw new Error('js-libp2p is measured over TCP only')

const waiting = []
let lines = 0
const input = createInterface({ input: process.stdin })
const arrived = () => { const w = waiting.shift(); w ? w() : lines++ }
input.on('line', arrived)
input.on('close', () => process.exit(0))
const waitLine = () => (lines > 0 ? (lines--, Promise.resolve()) : new Promise(r => waiting.push(r)))

const node = listen => createLibp2p({
  addresses: { listen: listen ? ['/ip4/127.0.0.1/tcp/0'] : [] },
  transports: [tcp()],
  connectionEncrypters: [noise()],
  streamMuxers: [yamux()],
  // The defaults accept 5 connections a second from one address, which on loopback
  // is every peer of the test.
  connectionManager: { inboundConnectionThreshold: 1e6, maxIncomingPendingConnections: 1e6, maxConnections: 1e6 }
})

const frame = payload => {
  const out = Buffer.allocUnsafe(4 + payload.length)
  out.writeUInt32LE(payload.length)
  out.set(payload, 4)
  return out
}

/** Calls `each` with every whole message; a message cut across events is joined. */
function onMessages (stream, each) {
  let rest = Buffer.alloc(0)
  let parts = []
  let held = 0
  stream.addEventListener('message', event => {
    const d = event.data
    const chunk = d instanceof Uint8Array ? d : d.subarray()
    parts.push(chunk)
    held += chunk.length
    if (rest.length + held < 4) return
    // Join only once the message at hand is whole, so a large one is copied once.
    const first = rest.length > 0 ? rest : parts[0]
    if (first.length >= 4) {
      const need = 4 + Buffer.from(first.buffer, first.byteOffset, 4).readUInt32LE()
      if (rest.length + held < need) return
    }
    let buf = rest.length === 0 && parts.length === 1
      ? Buffer.from(parts[0].buffer, parts[0].byteOffset, parts[0].length)
      : Buffer.concat([rest, ...parts])
    parts = []
    held = 0
    while (buf.length >= 4) {
      const n = buf.readUInt32LE()
      if (buf.length < 4 + n) break
      each(buf.subarray(4, 4 + n))
      buf = buf.subarray(4 + n)
    }
    rest = buf
  })
}

function serve (stream) {
  let bytes = 0; let total = 0; let acked = 0; let every = 0; let first = 0n
  onMessages(stream, m => {
    if (m[0] === 0x50) { stream.send(frame(m)); return }
    if (m[0] === 0x53) {
      bytes = acked = 0
      total = Number(m.readBigUInt64LE(1))
      every = m.readUInt32LE(9)
      return
    }
    if (bytes === 0) first = process.hrtime.bigint()
    bytes += m.length
    if (bytes - acked >= every || (total > 0 && bytes >= total)) {
      acked = bytes
      const ack = Buffer.alloc(17)
      ack[0] = 0x41
      ack.writeBigUInt64LE(BigInt(bytes), 1)
      ack.writeBigUInt64LE(process.hrtime.bigint() - first, 9)
      stream.send(frame(ack))
    }
  })
}

async function open () {
  const n = await node(false)
  return n.dialProtocol(multiaddr(args.addr), PROTO)
}

const modes = {
  async listen () {
    const n = await node(true)
    await n.handle(PROTO, (a, b) => serve(a.stream ?? a), { maxInboundStreams: 1e4 })
    console.log(`READY ${n.getMultiaddrs()[0]}`)
    for (let i = 0; i < 2; i++) { // SETTLE: collect the garbage, so that what is left is what is in use
      await waitLine()
      globalThis.gc()
      console.log('SETTLED')
    }
    await waitLine()
  },
  async dial () {
    const nodes = []
    for (let i = 0; i < num('peers', 100); i++) nodes.push(await node(false))
    const to = multiaddr(args.addr)
    console.log('PREPARED')
    await waitLine()
    const t0 = performance.now()
    const done = await Promise.allSettled(nodes.map(n => n.dial(to)))
    const ms = performance.now() - t0
    const up = done.filter(r => r.status === 'fulfilled').length
    if (up < nodes.length) console.error(done.find(r => r.status === 'rejected').reason)
    console.log(`RESULT ${JSON.stringify({ connected: up, ms })}`)
    await waitLine()
  },
  async rtt () {
    const stream = await open()
    const count = num('count', 5000)
    const msg = frame(Buffer.alloc(num('size', 64), 0x50))
    const us = []
    let t0
    const finished = new Promise(resolve => onMessages(stream, () => {
      us.push(Number(process.hrtime.bigint() - t0) / 1000)
      if (us.length === count) return resolve()
      t0 = process.hrtime.bigint()
      stream.send(msg)
    }))
    console.log('PREPARED')
    await waitLine()
    t0 = process.hrtime.bigint()
    stream.send(msg)
    await finished
    us.sort((a, b) => a - b)
    console.log(`RESULT ${JSON.stringify({ p50_us: us[count >> 1], p99_us: us[Math.floor(count * 0.99)] })}`)
    await waitLine()
  },
  async stream () {
    const stream = await open()
    const size = num('frame', 65536)
    const credit = num('credit', 4 << 20)
    const total = Math.floor(num('bytes', 2 ** 30) / size) * size
    let acked = 0; let rxNs = 0; let wake = () => {}
    onMessages(stream, m => {
      acked = Number(m.readBigUInt64LE(1))
      rxNs = Number(m.readBigUInt64LE(9))
      wake()
    })
    console.log('PREPARED')
    await waitLine()
    const start = Buffer.alloc(13)
    start[0] = 0x53
    start.writeBigUInt64LE(BigInt(total), 1)
    start.writeUInt32LE(num('ack', 256 << 10), 9)
    stream.send(frame(start))
    const msg = frame(Buffer.alloc(size, 0x44))
    const per = num('batch', 0) > 0 ? Math.max(1, Math.floor(65536 / msg.length)) : 1
    const joined = Buffer.concat(Array(per).fill(msg))
    const news = () => new Promise(resolve => { wake = resolve })
    for (let sent = 0; sent < total;) {
      while (sent + size - acked > credit) await news()
      const room = Math.min(per, Math.floor((credit - (sent - acked)) / size), (total - sent) / size)
      if (!stream.send(room === per ? joined : joined.subarray(0, room * msg.length))) await stream.onDrain()
      sent += room * size
    }
    while (acked < total) await news()
    console.log(`RESULT ${JSON.stringify({ bytes: acked, seconds: rxNs * 1e-9 })}`)
    await waitLine()
  }
}
await modes[process.argv[2]]()
process.exit(0)
