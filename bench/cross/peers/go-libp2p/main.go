// The go-libp2p peer of the cross-library benchmark. See ../../README.md for the
// contract every peer implements.
//
// A libp2p stream is bytes, not messages, so each message is length-prefixed.
// By default every message is one Stream.Write, the direct counterpart of one
// send(); --batch 1 puts a 64 KiB bufio.Writer in front, flushed when the window is
// full, which is what an application after throughput would write.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	quic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
)

const proto = "/cross-bench/1"

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "peer_go:", err)
		os.Exit(1)
	}
}

func newHost(transport string, listen bool) host.Host {
	opts := []libp2p.Option{
		libp2p.DisableRelay(),
		libp2p.DisableMetrics(),
		// The default limits refuse a hundred connections from one address, which
		// on loopback is every peer of the test.
		libp2p.ResourceManager(&network.NullResourceManager{}),
	}
	addr := "/ip4/127.0.0.1/tcp/0"
	if transport == "tcp" {
		opts = append(opts, libp2p.Transport(tcp.NewTCPTransport), libp2p.Security(noise.ID, noise.New),
			libp2p.Muxer(yamux.ID, yamux.DefaultTransport))
	} else {
		opts = append(opts, libp2p.Transport(quic.NewTransport))
		addr = "/ip4/127.0.0.1/udp/0/quic-v1"
	}
	if listen {
		opts = append(opts, libp2p.ListenAddrStrings(addr))
	} else {
		opts = append(opts, libp2p.NoListenAddrs)
	}
	h, err := libp2p.New(opts...)
	check(err)
	return h
}

func readMsg(r *bufio.Reader, buf []byte) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(head[:])
	if int(n) > cap(buf) {
		return nil, fmt.Errorf("message of %d bytes", n)
	}
	_, err := io.ReadFull(r, buf[:n])
	return buf[:n], err
}

func frame(payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(out, uint32(len(payload)))
	copy(out[4:], payload)
	return out
}

func serve(s network.Stream) {
	r := bufio.NewReaderSize(s, 65536)
	buf := make([]byte, 1<<20)
	var bytes, total, acked, every uint64
	var first time.Time
	ack := frame(make([]byte, 17))
	ack[4] = 'A'
	for {
		m, err := readMsg(r, buf)
		if err != nil {
			s.Reset()
			return
		}
		switch m[0] {
		case 'P':
			if _, err := s.Write(frame(m)); err != nil {
				return
			}
		case 'S':
			bytes, acked = 0, 0
			total = binary.LittleEndian.Uint64(m[1:])
			every = uint64(binary.LittleEndian.Uint32(m[9:]))
		case 'D':
			if bytes == 0 {
				first = time.Now()
			}
			bytes += uint64(len(m))
			if bytes-acked >= every || (total > 0 && bytes >= total) {
				acked = bytes
				binary.LittleEndian.PutUint64(ack[5:], bytes)
				binary.LittleEndian.PutUint64(ack[13:], uint64(time.Since(first).Nanoseconds()))
				if _, err := s.Write(ack); err != nil {
					return
				}
			}
		}
	}
}

var args = map[string]string{"transport": "tcp"}

func num(key string, fallback uint64) uint64 {
	if v, ok := args[key]; ok {
		n, err := strconv.ParseUint(v, 10, 64)
		check(err)
		return n
	}
	return fallback
}

var stdin = bufio.NewReader(os.Stdin)

func waitLine() { stdin.ReadString('\n') }

func target() peer.AddrInfo {
	info, err := peer.AddrInfoFromString(args["addr"])
	check(err)
	return *info
}

func open() network.Stream {
	h := newHost(args["transport"], false)
	ctx := context.Background()
	check(h.Connect(ctx, target()))
	s, err := h.NewStream(ctx, target().ID, proto)
	check(err)
	return s
}

func dial() {
	n := int(num("peers", 100))
	hosts := make([]host.Host, n)
	for i := range hosts {
		hosts[i] = newHost(args["transport"], false)
	}
	to := target()
	fmt.Println("PREPARED")
	waitLine()
	t0 := time.Now()
	var wg sync.WaitGroup
	var mu sync.Mutex
	up := 0
	for _, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := h.Connect(ctx, to); err == nil {
				mu.Lock()
				up++
				mu.Unlock()
			} else {
				fmt.Fprintln(os.Stderr, err)
			}
		}()
	}
	wg.Wait()
	fmt.Printf("RESULT {\"connected\":%d,\"ms\":%.3f}\n", up, float64(time.Since(t0).Microseconds())/1000)
	waitLine()
}

func rtt() {
	s := open()
	count := int(num("count", 5000))
	payload := make([]byte, num("size", 64))
	payload[0] = 'P'
	msg := frame(payload)
	r := bufio.NewReaderSize(s, 65536)
	buf := make([]byte, 65536)
	us := make([]float64, 0, count)
	fmt.Println("PREPARED")
	waitLine()
	for range count {
		t0 := nanotime()
		_, err := s.Write(msg)
		check(err)
		_, err = readMsg(r, buf)
		check(err)
		us = append(us, float64(nanotime()-t0)/1000)
	}
	slices.Sort(us)
	fmt.Printf("RESULT {\"p50_us\":%.2f,\"p99_us\":%.2f}\n", us[len(us)/2], us[len(us)*99/100])
	waitLine()
}

func stream() {
	s := open()
	size, credit, seconds := num("frame", 65536), num("credit", 4<<20), num("seconds", 0)
	total := num("bytes", 1<<30) / size * size
	if seconds > 0 {
		total = 0
	}
	var mu sync.Mutex
	cond := sync.NewCond(&mu)
	var acked, rxNs uint64
	expired := false
	go func() {
		r := bufio.NewReaderSize(s, 65536)
		buf := make([]byte, 65536)
		for {
			m, err := readMsg(r, buf)
			if err != nil {
				return
			}
			mu.Lock()
			acked, rxNs = binary.LittleEndian.Uint64(m[1:]), binary.LittleEndian.Uint64(m[9:])
			mu.Unlock()
			cond.Signal()
		}
	}()
	fmt.Println("PREPARED")
	waitLine()
	start := make([]byte, 13)
	start[0] = 'S'
	binary.LittleEndian.PutUint64(start[1:], total)
	binary.LittleEndian.PutUint32(start[9:], uint32(num("ack", 256<<10)))
	_, err := s.Write(frame(start))
	check(err)
	payload := make([]byte, size)
	payload[0] = 'D'
	msg := frame(payload)
	limit := 120 * time.Second
	if seconds > 0 {
		limit = time.Duration(seconds) * time.Second
	}
	// A stream's Write blocks on flow control; the deadline ends one that is stuck there.
	s.SetWriteDeadline(time.Now().Add(limit))
	time.AfterFunc(limit, func() { mu.Lock(); expired = true; mu.Unlock(); cond.Broadcast() })
	batch := num("batch", 0) > 0
	w := bufio.NewWriterSize(s, 65536)
	var sent uint64
	for total == 0 || sent < total {
		mu.Lock()
		for sent+size-acked > credit && !expired {
			if batch && w.Buffered() > 0 {
				mu.Unlock()
				w.Flush()
				mu.Lock()
				continue
			}
			cond.Wait()
		}
		over := expired
		mu.Unlock()
		if over {
			break
		}
		if batch {
			_, err = w.Write(msg)
		} else {
			_, err = s.Write(msg)
		}
		if err != nil {
			break
		}
		sent += size
	}
	w.Flush()
	mu.Lock()
	for total > 0 && acked < total && !expired {
		cond.Wait()
	}
	got, secs := acked, float64(rxNs)*1e-9
	mu.Unlock()
	if seconds > 0 {
		secs = float64(seconds)
	} else if got < total {
		check(fmt.Errorf("transfer timed out"))
	}
	fmt.Printf("RESULT {\"bytes\":%d,\"seconds\":%.6f}\n", got, secs)
	waitLine()
}

func main() {
	for i := 2; i+1 < len(os.Args); i += 2 {
		args[strings.TrimPrefix(os.Args[i], "--")] = os.Args[i+1]
	}
	switch os.Args[1] {
	case "listen":
		h := newHost(args["transport"], true)
		h.SetStreamHandler(proto, serve)
		fmt.Printf("READY %s/p2p/%s\n", h.Addrs()[0], h.ID())
		for range 2 { // SETTLE: collect the garbage, so that what is left is what is in use
			waitLine()
			debug.FreeOSMemory()
			fmt.Println("SETTLED")
		}
		waitLine()
	case "dial":
		dial()
	case "rtt":
		rtt()
	case "stream":
		stream()
	}
}
