/**
 * A chat room with no server.
 *
 *   node chat.js <name> [room] [port]
 *
 * Everyone who runs it with the same room is in the same chat. Nodes on one
 * network find each other over mDNS within seconds; elsewhere the DHT finds
 * them, which takes longer. `/connect <host> <port>` dials someone directly.
 */

'use strict';

const readline = require('readline');
const { RatsNode, setLogLevel } = require('../lib/index');   // require('librats') in your own project

const [name = 'anon', room = 'lobby', port = '0'] = process.argv.slice(2);
setLogLevel('error');    // library logs would interleave with the chat

// The protocol is bound into the handshake: only nodes in the same room can
// connect, and the DHT, which searches by protocol, looks for exactly them.
const node = new RatsNode({ protocol: `rats-chat/${room}`, listenPort: Number(port) });

node.enableMdns();       // the local network
node.enableDht();        // the internet
node.enableJson();       // messages are { name, text } objects

const short = (peerId) => peerId.slice(0, 8);

node.onPeerConnected((peerId) => print(`* ${short(peerId)} joined`));
node.onPeerDisconnected((peerId, reason) => print(`* ${short(peerId)} left (${reason})`));
node.onJson('say', (peerId, msg) => {
  // Anything can arrive from a peer, so check the shape before using it.
  if (typeof msg?.text !== 'string') return;
  print(`${String(msg.name).slice(0, 32)}: ${msg.text}`);
});

node.start();
console.log(`room "${room}", port ${node.listenPort}, id ${short(node.localId)}`);
console.log('/connect <host> <port>, /peers, /quit\n');

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
rl.setPrompt('> ');
rl.prompt();

rl.on('line', (line) => {
  const [command, ...args] = line.trim().split(/\s+/);
  try {
    if (command === '/connect') node.connect(args[0], Number(args[1]));
    else if (command === '/peers') console.log(node.peerIds.map(short).join(' ') || 'nobody yet');
    else if (command === '/quit') return rl.close();
    else if (line.trim()) node.broadcastJson('say', { name, text: line.trim() });
  } catch (err) {
    console.log(`! ${err.message}`);
  }
  rl.prompt();
});

// Ctrl+C or Ctrl+D. The node's callbacks keep the process alive, so destroy it.
let closed = false;
rl.on('SIGINT', () => rl.close());
rl.on('close', () => {
  closed = true;
  node.destroy();
});

// Print over the prompt line without mangling what is being typed.
function print(text) {
  if (closed) return;   // a last event can arrive while the node is being destroyed
  readline.clearLine(process.stdout, 0);
  readline.cursorTo(process.stdout, 0);
  console.log(text);
  rl.prompt(true);
}
