# bench/cross — librats against other P2P libraries

The rest of `bench/` compares librats with its own past. This directory compares it
with other libraries, from the outside: every library gets a small program that
speaks the same command line, and one runner starts them, times them and reads their
memory and CPU. The figures in the main README and in the blog posts come from here.

| subject | built from | transports |
|---|---|---|
| `librats` | this checkout | TCP, UDP |
| `librats from Node.js` | this checkout's `nodejs/` | TCP, UDP |
| `librats (old)` | any earlier tag, `build --old <tag>` | TCP, UDP |
| `go-libp2p` | `peers/go-libp2p/go.mod` | TCP + Noise + yamux, QUIC |
| `rust-libp2p` | `peers/rust-libp2p/Cargo.lock` | TCP + Noise + yamux, QUIC |
| `js-libp2p` | `peers/js-libp2p/package-lock.json` | TCP + Noise + yamux |

## Measuring

Needs CMake, Ninja, a C++20 compiler and Python with `psutil`. Go, Rust and Node.js
are optional: a library whose toolchain is missing is left out.

```bash
python bench/cross/cross.py build --old 2.1.4          # everything into bench/cross/build/
python bench/cross/cross.py run --out bench/cross/results/<date>-<machine>.json
python bench/cross/cross.py report bench/cross/results/<date>-<machine>.json
```

A full run takes about a quarter of an hour, because rounds are repeated and libraries are
measured one at a time. `--scenarios path --rounds 1` and `--subjects librats-udp
go-quic` narrow it down; measuring into an existing file replaces only the scenarios
and subjects named. On Windows with MinGW, have the compiler's own `bin` first in
`PATH`, or the programs may load another toolchain's `libstdc++`.

Run it on a quiet machine on mains power, and compare results from the same machine
only. To move to another one, measure everything again there, the old version too.

## Scenarios

| | what happens | what is reported |
|---|---|---|
| `footprint` | A listener starts and idles for 3 s. Then 100 clients with 100 identities dial it at once and stay. | time from starting the process to listening, resident memory idle and with 100 peers, memory per peer, connections per second, CPU per handshake |
| `rtt` | 64 bytes there and back, one at a time, 5000 times | median and 99th percentile |
| `bulk` | 512 MiB in 64 KiB messages | MB/s, CPU per gigabyte |
| `small` | 500 000 messages of 256 bytes | messages per second, CPU per message |
| `path` | As much as fits in 8 s through an emulated link: 100 Mbit/s, 40 ms round trip, a 500 KB queue, and 0 to 5 % of the packets lost in each direction. UDP transports only. | Mbit/s |

## The rules

* **Two processes, real sockets, encryption on.** Everything runs over loopback; for
  `path`, `tools/udp_path.cpp` stands between the two and plays the link.
* **Counters are read from outside**, the same way for every library. CPU is both
  processes together, without start-up. On Windows it is counted in cycles
  (`QueryProcessCycleTime`), because the usual figure moves in 15.6 ms ticks.
* **The receiver keeps the time** in `bulk` and `small`, from the first message to
  the last.
* **Pacing is the application's**: a sender has at most 4 MiB (1 MiB for `small`)
  that the receiving application has not confirmed. How often it confirms changes the
  result, and differently per library, so `bulk` tries three cadences and reports each
  library at its best one.
* **Messages are messages.** librats delivers whole messages; a libp2p stream carries
  bytes, so those peers prefix each message with its length.
* **`small` has two figures for libp2p.** One write per message is the counterpart of
  one `send()`. *Batched* joins messages in the application first, which librats does
  by itself. Quote both.
* **Memory per peer** is private memory after a garbage collection, where the language
  has one, before and after the 100 connections. Idle memory is as the system shows it,
  with nothing collected first.
* **Defaults, except where a default would refuse the test**: go-libp2p's resource
  manager and js-libp2p's inbound limit both stop many connections from one address,
  which on loopback is every client. Logging is at errors only.
* **Rounds rotate through the libraries** instead of finishing one before the next, so
  a machine that warms up slows all of them. The report shows medians; the JSON keeps
  every round.

## Old against new, inside the library

Two sets of published figures come from the suites one directory up, built once from this
checkout and once from the old tag (`build --old` leaves its sources in
`bench/cross/build/old-src`):

```bash
cmake -S bench -B bench/build -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build bench/build
cmake -S bench/cross/build/old-src/bench -B bench/build-old -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build bench/build-old
```

* **Encryption**: `bench_crypto` of each; the `librats` rows.
* **Time for a 24 KB answer on a lossy link**: the `tail` table of `bench_path`. Run the
  current one with `--seeds=16`. 2.1.4 has no such option and always draws the same losses:
  to average it too, change the seed in `rng_(12345)` in its `bench_path.cpp` and run it
  once per seed. The test itself is the same in both.

`bench_path` is a model in virtual time, so its figures do not depend on the machine.

## What it does not say

Loopback has no delay and no loss, so everything but `path` is the cost of the code, not
the speed of a network. `path` is one flow on a modelled link with random loss: how
flows share a bottleneck is `bench_path`'s `compete` table. There are no relays, NATs or
discovery here, and interoperability, which is what much of libp2p is for, does not show
up in any figure.

## Adding a library

Write a program with these modes, add a line to `SUBJECTS` in `cross.py`, and build it in
`build()`. Options are `--name value` pairs; `--transport` and `--addr` are always given
where they apply.

| mode | behaviour |
|---|---|
| `listen` | Print `READY <address>`. Answer each of two lines on stdin with `SETTLED`, after collecting garbage. Exit on the third, or when stdin closes. |
| `dial --peers N` | Create N nodes, print `PREPARED`, wait for a line, dial from all of them at once, print `RESULT {"connected", "ms"}`, hold the connections until stdin says or closes. |
| `rtt --count --size` | Connect, `PREPARED`, wait for a line, ping one at a time, `RESULT {"p50_us", "p99_us"}`. |
| `stream --bytes` or `--seconds`, `--frame --credit --ack [--batch 1]` | Connect, `PREPARED`, wait for a line, send, `RESULT {"bytes", "seconds"}`. |

A message is one tag byte and its payload, integers little-endian: `P` ping, returned as
it is; `S` start, `u64` total bytes (0 for open-ended) and `u32` bytes per
acknowledgement; `D` data; `A` acknowledgement, `u64` bytes received and `u64`
nanoseconds since the first of them.
