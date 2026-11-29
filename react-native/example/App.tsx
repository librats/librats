/**
 * Verifies react-native-librats on one device: each test creates two nodes in
 * this process, dials one from the other over the loopback, and checks that what
 * goes in comes out. The same checks as the Swift package tests in ios/, driven
 * through JS.
 */
import React, { useCallback, useRef, useState } from 'react';
import { Button, Platform, ScrollView, StyleSheet, Text, View } from 'react-native';
import { CachesDirectoryPath, mkdir, readFile, unlink, writeFile } from '@dr.pogodin/react-native-fs';
import { RatsNode, decodeUtf8, libraryVersion, setLogLevel } from 'react-native-librats';
import type { FileCompletion } from 'react-native-librats';

setLogLevel('warn');

const TIMEOUT_MS = 15000;

/** Resolves with the first value `listen` reports, or rejects after `ms`. */
function first<T>(what: string, listen: (resolve: (value: T) => void) => () => void, ms = TIMEOUT_MS) {
  return new Promise<T>((resolve, reject) => {
    let unsubscribe = () => {};
    const timer = setTimeout(() => {
      unsubscribe();
      reject(new Error(`no ${what} within ${ms} ms`));
    }, ms);
    unsubscribe = listen((value) => {
      clearTimeout(timer);
      unsubscribe();
      resolve(value);
    });
  });
}

/** A listening server and a dial-only client; `setUp` runs before either starts. */
async function connectedPair(
  log: (line: string) => void,
  setUp: (server: RatsNode, client: RatsNode) => void = () => {},
) {
  const server = new RatsNode();
  const client = new RatsNode({ dialOnly: true });
  setUp(server, client);
  const connected = first<string>('handshake', (done) => client.onPeerConnected(done));
  server.start();
  client.start();
  log(`server ${server.localId.slice(0, 12)}... on port ${server.listenPort}`);
  client.connect('127.0.0.1', server.listenPort);
  const peer = await connected;
  log(`handshake over ${client.peerInfo(peer)?.transport ?? '?'}`);
  return { server, client };
}

async function chatTest(log: (line: string) => void) {
  const { server, client } = await connectedPair(log, (s, c) => {
    // The server echoes whatever lands on "chat" back to its sender.
    s.onMessage('chat', (peerId, data) => s.send(peerId, 'chat', data));
    c.onMessage('chat', () => {}); // the channel must exist before start
  });
  try {
    const echoed = first<string>('echo', (done) => client.onMessage('chat', (_, data) => done(decodeUtf8(data))));
    const text = `hello from ${Platform.OS} 👋`;
    client.send(server.localId, 'chat', text);
    const got = await echoed;
    if (got !== text) throw new Error(`echo mismatch: ${got}`);
    log(`echo verified: "${got}"`);

    const gone = first<string>('disconnect', (done) => client.onPeerDisconnected((_, reason) => done(reason)));
    client.disconnect(server.localId);
    log(`disconnect reason: ${await gone}`);
  } finally {
    client.dispose();
    server.dispose();
  }
}

async function fileTest(log: (line: string) => void) {
  const dir = `${CachesDirectoryPath}/librats-example`;
  await mkdir(`${dir}/tmp-a`);
  await mkdir(`${dir}/tmp-b`);
  const source = `${dir}/source.txt`;
  const dest = `${dir}/received.txt`;
  await unlink(dest).catch(() => {});
  const body = 'librats file transfer test line\n'.repeat(16384); // 512 KiB
  await writeFile(source, body, 'utf8');

  const { server, client } = await connectedPair(log, (s, c) => {
    s.enableFileTransfer({ tempDirectory: `${dir}/tmp-a` });
    c.enableFileTransfer({ tempDirectory: `${dir}/tmp-b` });
    s.onFileOffer((offer) => {
      log(`offer: ${offer.name}, ${offer.size} bytes`);
      s.acceptFile(offer.peerId, offer.transferId, dest);
    });
  });
  try {
    let progressEvents = 0;
    const offProgress = server.onFileProgress(() => progressEvents++);
    const done = first<FileCompletion>('completion', (resolve) => server.onFileComplete(resolve), 30000);
    if (client.sendFile(server.localId, source) === 0) throw new Error('source not readable');
    const completion = await done;
    offProgress();
    if (!completion.success) throw new Error('transfer failed');
    const received = await readFile(dest, 'utf8');
    if (received !== body) throw new Error('received bytes differ');
    log(`${body.length} bytes received and identical, ${progressEvents} progress events`);
  } finally {
    client.dispose();
    server.dispose();
  }
}

async function pubsubTest(log: (line: string) => void) {
  const { server, client } = await connectedPair(log, (s, c) => {
    s.enablePubSub();
    c.enablePubSub();
  });
  try {
    const got = first<string>('publish', (done) =>
      server.subscribe('rooms/test', (peerId, data) => {
        if (peerId === client.localId) done(decodeUtf8(data)); // not our own echo
      }),
    );
    const offClient = client.subscribe('rooms/test', () => {});
    // Subscriptions are announced asynchronously and the mesh forms on the
    // heartbeat: publish until a message gets through.
    const timer = setInterval(() => client.publish('rooms/test', 'ping'), 250);
    try {
      log(`received "${await got}" over the mesh`);
    } finally {
      clearInterval(timer);
      offClient();
    }
  } finally {
    client.dispose();
    server.dispose();
  }
}

export default function App() {
  const [lines, setLines] = useState<string[]>([`librats ${libraryVersion()}`]);
  const busy = useRef(false);
  const log = useCallback((line: string) => setLines((all) => [...all, line]), []);

  const run = useCallback(
    (name: string, test: (log: (line: string) => void) => Promise<void>) => async () => {
      if (busy.current) return;
      busy.current = true;
      log(`--- ${name}`);
      try {
        await test(log);
        log('PASS');
      } catch (e) {
        log(`FAIL: ${e instanceof Error ? e.message : String(e)}`);
      } finally {
        busy.current = false;
      }
    },
    [log],
  );

  return (
    <View style={styles.root}>
      <View style={styles.buttons}>
        <Button title="chat test" onPress={run('chat', chatTest)} />
        <Button title="file test" onPress={run('file', fileTest)} />
        <Button title="pubsub test" onPress={run('pubsub', pubsubTest)} />
      </View>
      <ScrollView style={styles.log}>
        {lines.map((line, i) => (
          <Text key={i} style={styles.line}>
            {line}
          </Text>
        ))}
      </ScrollView>
    </View>
  );
}

// Plain padding instead of a safe-area library: react-native-safe-area-context's
// Fabric component has needed debug-only React Native symbols the prebuilt core
// does not export, which fails the iOS link.
const styles = StyleSheet.create({
  root: { flex: 1, paddingTop: 60, paddingHorizontal: 16, backgroundColor: '#fff' },
  buttons: { flexDirection: 'row', justifyContent: 'space-around', marginBottom: 12 },
  log: { flex: 1 },
  line: { fontFamily: Platform.select({ ios: 'Menlo', default: 'monospace' }), fontSize: 12, color: '#222' },
});
