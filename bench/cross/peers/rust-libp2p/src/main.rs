//! The rust-libp2p peer of the cross-library benchmark. See ../../../README.md for the
//! contract every peer implements.
//!
//! A libp2p stream is bytes, not messages, so each message is length-prefixed. By
//! default every message is written and flushed on its own, the direct counterpart of
//! one send(); `--batch 1` flushes only when the window is full.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::{Multiaddr, PeerId, Stream, StreamProtocol, Swarm, multiaddr::Protocol, noise, swarm::SwarmEvent, tcp, yamux};
use tokio::sync::Notify;

const PROTO: StreamProtocol = StreamProtocol::new("/cross-bench/1");
type Args = HashMap<String, String>;

fn num(a: &Args, key: &str, fallback: u64) -> u64 {
    a.get(key).map_or(fallback, |v| v.parse().unwrap())
}
fn say(line: String) {
    println!("{line}");
    std::io::stdout().flush().unwrap();
}
async fn wait_line() {
    tokio::task::spawn_blocking(|| {
        let mut s = String::new();
        std::io::stdin().lock().read_line(&mut s).unwrap();
    })
    .await
    .unwrap();
}

fn swarm(transport: &str) -> Swarm<libp2p_stream::Behaviour> {
    let idle = |c: libp2p::swarm::Config| c.with_idle_connection_timeout(Duration::from_secs(600));
    let b = libp2p::SwarmBuilder::with_new_identity().with_tokio();
    if transport == "tcp" {
        b.with_tcp(tcp::Config::default().nodelay(true), noise::Config::new, yamux::Config::default)
            .unwrap()
            .with_behaviour(|_| libp2p_stream::Behaviour::new())
            .unwrap()
            .with_swarm_config(idle)
            .build()
    } else {
        b.with_quic()
            .with_behaviour(|_| libp2p_stream::Behaviour::new())
            .unwrap()
            .with_swarm_config(idle)
            .build()
    }
}

async fn read_msg(r: &mut (impl futures::AsyncRead + Unpin), buf: &mut Vec<u8>) -> std::io::Result<()> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head).await?;
    buf.resize(u32::from_le_bytes(head) as usize, 0);
    r.read_exact(buf).await
}
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

async fn serve(s: Stream) -> std::io::Result<()> {
    let (r, mut w) = s.split();
    let mut r = futures::io::BufReader::with_capacity(65536, r);
    let mut m = Vec::new();
    let (mut bytes, mut total, mut acked, mut every) = (0u64, 0u64, 0u64, 0u64);
    let mut first = Instant::now();
    loop {
        read_msg(&mut r, &mut m).await?;
        match m[0] {
            b'P' => {
                w.write_all(&frame(&m)).await?;
                w.flush().await?;
            }
            b'S' => {
                (bytes, acked) = (0, 0);
                total = u64::from_le_bytes(m[1..9].try_into().unwrap());
                every = u32::from_le_bytes(m[9..13].try_into().unwrap()) as u64;
            }
            _ => {
                if bytes == 0 {
                    first = Instant::now();
                }
                bytes += m.len() as u64;
                if bytes - acked >= every || (total > 0 && bytes >= total) {
                    acked = bytes;
                    let mut ack = vec![b'A'];
                    ack.extend_from_slice(&bytes.to_le_bytes());
                    ack.extend_from_slice(&(first.elapsed().as_nanos() as u64).to_le_bytes());
                    w.write_all(&frame(&ack)).await?;
                    w.flush().await?;
                }
            }
        }
    }
}

async fn listen(a: Args) {
    let mut sw = swarm(&a["transport"]);
    let mut incoming = sw.behaviour().new_control().accept(PROTO).unwrap();
    tokio::spawn(async move {
        while let Some((_, s)) = incoming.next().await {
            tokio::spawn(serve(s));
        }
    });
    let addr = if a["transport"] == "tcp" { "/ip4/127.0.0.1/tcp/0" } else { "/ip4/127.0.0.1/udp/0/quic-v1" };
    sw.listen_on(addr.parse().unwrap()).unwrap();
    let end = async {
        for _ in 0..2 {
            wait_line().await; // SETTLE: nothing here is garbage-collected
            say("SETTLED".into());
        }
        wait_line().await;
    };
    tokio::pin!(end);
    loop {
        tokio::select! {
            e = sw.select_next_some() => if let SwarmEvent::NewListenAddr { address, .. } = e {
                say(format!("READY {address}/p2p/{}", sw.local_peer_id()));
            },
            _ = &mut end => return,
        }
    }
}

fn target(a: &Args) -> (Multiaddr, PeerId) {
    let addr: Multiaddr = a["addr"].parse().unwrap();
    let id = addr.iter().find_map(|p| if let Protocol::P2p(id) = p { Some(id) } else { None }).unwrap();
    (addr, id)
}

async fn dial(a: Args) {
    let n = num(&a, "peers", 100) as usize;
    let (addr, _) = target(&a);
    let mut swarms: Vec<_> = (0..n).map(|_| swarm(&a["transport"])).collect();
    say("PREPARED".into());
    wait_line().await;
    let t0 = Instant::now();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    for mut sw in swarms.drain(..) {
        sw.dial(addr.clone()).unwrap();
        let tx = tx.clone();
        tokio::spawn(async move {
            loop {
                match sw.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { .. } => tx.send(true).unwrap(),
                    SwarmEvent::OutgoingConnectionError { error, .. } => {
                        eprintln!("{error}");
                        tx.send(false).unwrap();
                    }
                    _ => {}
                }
            }
        });
    }
    let mut up = 0;
    for _ in 0..n {
        up += rx.recv().await.unwrap() as usize;
    }
    say(format!("RESULT {{\"connected\":{up},\"ms\":{:.3}}}", t0.elapsed().as_secs_f64() * 1e3));
    wait_line().await;
}

async fn open(a: &Args) -> Stream {
    let (addr, id) = target(a);
    let mut sw = swarm(&a["transport"]);
    let mut control = sw.behaviour().new_control();
    sw.dial(addr).unwrap();
    while !matches!(sw.select_next_some().await, SwarmEvent::ConnectionEstablished { .. }) {}
    tokio::spawn(async move { loop { sw.select_next_some().await; } });
    control.open_stream(id, PROTO).await.unwrap()
}

async fn rtt(a: Args) {
    let (r, mut w) = open(&a).await.split();
    let mut r = futures::io::BufReader::with_capacity(65536, r);
    let msg = frame(&vec![b'P'; num(&a, "size", 64) as usize]);
    let count = num(&a, "count", 5000) as usize;
    let (mut us, mut buf) = (Vec::with_capacity(count), Vec::new());
    say("PREPARED".into());
    wait_line().await;
    for _ in 0..count {
        let t0 = Instant::now();
        w.write_all(&msg).await.unwrap();
        w.flush().await.unwrap();
        read_msg(&mut r, &mut buf).await.unwrap();
        us.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    us.sort_by(f64::total_cmp);
    say(format!("RESULT {{\"p50_us\":{:.2},\"p99_us\":{:.2}}}", us[count / 2], us[count * 99 / 100]));
    wait_line().await;
}

async fn stream(a: Args) {
    let (r, mut w) = open(&a).await.split();
    let (size, credit, seconds) = (num(&a, "frame", 65536), num(&a, "credit", 4 << 20), num(&a, "seconds", 0));
    let total = if seconds > 0 { 0 } else { num(&a, "bytes", 1 << 30) / size * size };
    let batch = num(&a, "batch", 0) > 0;
    let (acked, rx_ns, more) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(Notify::new()));
    {
        let (acked, rx_ns, more) = (acked.clone(), rx_ns.clone(), more.clone());
        tokio::spawn(async move {
            let mut r = futures::io::BufReader::with_capacity(65536, r);
            let mut m = Vec::new();
            while read_msg(&mut r, &mut m).await.is_ok() {
                rx_ns.store(u64::from_le_bytes(m[9..17].try_into().unwrap()), Ordering::Relaxed);
                acked.store(u64::from_le_bytes(m[1..9].try_into().unwrap()), Ordering::Release);
                more.notify_one();
            }
        });
    }
    say("PREPARED".into());
    wait_line().await;
    let mut start = vec![b'S'];
    start.extend_from_slice(&total.to_le_bytes());
    start.extend_from_slice(&(num(&a, "ack", 256 << 10) as u32).to_le_bytes());
    w.write_all(&frame(&start)).await.unwrap();
    let msg = frame(&vec![b'D'; size as usize]);
    let limit = Duration::from_secs(if seconds > 0 { seconds } else { 120 });
    let send = async {
        let mut sent = 0u64;
        while total == 0 || sent < total {
            while sent + size - acked.load(Ordering::Acquire) > credit {
                w.flush().await.unwrap();
                more.notified().await;
            }
            w.write_all(&msg).await.unwrap();
            if !batch {
                w.flush().await.unwrap();
            }
            sent += size;
        }
        w.flush().await.unwrap();
        while acked.load(Ordering::Acquire) < total {
            more.notified().await;
        }
    };
    let finished = tokio::time::timeout(limit, send).await.is_ok();
    assert!(finished || seconds > 0, "transfer timed out");
    let secs = if seconds > 0 { seconds as f64 } else { rx_ns.load(Ordering::Relaxed) as f64 * 1e-9 };
    say(format!("RESULT {{\"bytes\":{},\"seconds\":{secs:.6}}}", acked.load(Ordering::Acquire)));
    wait_line().await;
}

#[tokio::main]
async fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let mut a = Args::from([("transport".into(), "tcp".into())]);
    for kv in argv[2..].chunks_exact(2) {
        a.insert(kv[0].trim_start_matches("--").into(), kv[1].clone());
    }
    match argv[1].as_str() {
        "listen" => listen(a).await,
        "dial" => dial(a).await,
        "rtt" => rtt(a).await,
        "stream" => stream(a).await,
        other => panic!("unknown mode {other}"),
    }
    std::process::exit(0);
}
