// ─────────────────────────────────────────────────────────────────────────────
//  bench_rx — the receive path, before and after 5d64343.
//
//  What is under test is NOT ReceiveBuffer in isolation — a buffer is only as
//  good as the read loop driving it. So both the old and the new read loops are
//  reproduced here verbatim from their respective commits:
//
//    mesh/old   Connection::on_readable @5d64343^  — drain the socket to
//               EWOULDBLOCK, *then* parse; normalize() once front waste > 64 KiB.
//    mesh/new   Connection::on_readable @5d64343   — parse after every read; size
//               the buffer from the block length already on the wire (rx_need_).
//    bt/old     PeerConnection::do_read @5d64343^  — same shape, 64 KiB reads,
//               normalize() past 1 MiB of front waste.
//    bt/new     PeerConnection::do_read @5d64343.
//
//  The socket is mocked (net_mock.h) so recv() call counts are exact and
//  repeatable; the allocator is instrumented (alloc_track.h) so heap churn and
//  peak residency are exact too.
//
//  Message consumption is deliberately trivial (checksum the body): this
//  measures the plumbing, not the crypto behind it.
// ─────────────────────────────────────────────────────────────────────────────

#include "framework/bench.h"
#include "framework/alloc_track.h"
#include "baseline/legacy_buffers.h"
#include "support/net_mock.h"

#include "librats/wire/frame.h"

#include <degitx/net/receive_buffer.hpp>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <span>
#include <string>
#include <vector>

using librats::ByteView;
namespace framer = librats::framer;

// ── Wire images ──────────────────────────────────────────────────────────────
//
// The exact byte stream a peer would put on the socket, so both implementations
// parse identical input.

namespace wire {

/// librats mesh: [u32 len][body] blocks.
std::vector<uint8_t> mesh(const std::vector<std::size_t>& body_sizes) {
    std::vector<uint8_t> out;
    for (std::size_t n : body_sizes) {
        std::vector<uint8_t> body(n);
        for (std::size_t i = 0; i < n; ++i) body[i] = uint8_t(i * 31 + 7);
        framer::encode_block(out, ByteView(body));
    }
    return out;
}

/// BitTorrent: [u32 len][id][payload].
std::vector<uint8_t> bt(const std::vector<std::pair<uint8_t, std::size_t>>& msgs) {
    std::vector<uint8_t> out;
    for (auto [id, payload] : msgs) {
        const std::uint32_t len = std::uint32_t(payload + 1);
        out.push_back(uint8_t(len >> 24));
        out.push_back(uint8_t(len >> 16));
        out.push_back(uint8_t(len >> 8));
        out.push_back(uint8_t(len));
        out.push_back(id);
        for (std::size_t i = 0; i < payload; ++i) out.push_back(uint8_t(i * 17 + 3));
    }
    return out;
}

std::vector<std::size_t> repeat(std::size_t n, std::size_t size) {
    return std::vector<std::size_t>(n, size);
}

}  // namespace wire

// ── Message sink ─────────────────────────────────────────────────────────────

static std::uint64_t g_sink = 0;

static inline void consume_body(const uint8_t* p, std::size_t n) {
    // Touch the head and the tail so the parse cannot be optimized away, but stay
    // cheap: the point is the buffer plumbing, not a fake payload cost.
    g_sink += n + (n ? p[0] + p[n - 1] : 0);
    bench::do_not_optimize(g_sink);
}

// ── mesh: the OLD read loop (Connection::on_readable @5d64343^) ───────────────

struct MeshRxOld {
    static constexpr std::size_t kRecvChunk    = 16 * 1024;
    static constexpr std::size_t kCompactWaste = 64 * 1024;

    librats_legacy::ReceiveBuffer rx_{512};  // Connection had `rx_{512}`

    void on_readable(mock::RxKernel& k) {
        // Drain the kernel buffer first…
        while (true) {
            rx_.ensure_space(kRecvChunk);
            const std::ptrdiff_t n = k.recv(rx_.write_ptr(), rx_.write_space());
            if (n > 0) {
                rx_.received(std::size_t(n));
                continue;
            }
            break;  // EWOULDBLOCK
        }
        // …and only then parse whatever accumulated.
        while (rx_.size() > 0) {
            const auto b = framer::try_take_block(rx_.data(), rx_.size());
            if (b.status != framer::Block::Ok) break;
            consume_body(b.body.data(), b.body.size());
            rx_.consume(b.consumed);
        }
        if (rx_.front_waste() > kCompactWaste) rx_.normalize();
    }

    std::size_t capacity() const { return rx_.capacity(); }
};

// ── mesh: the NEW read loop (Connection::on_readable @5d64343) ────────────────

struct MeshRxNew {
    static constexpr std::size_t kRecvChunk       = 16 * 1024;
    static constexpr std::size_t kMaxEagerReserve = 1024 * 1024;

    degitx::net::ReceiveBuffer rx_;
    std::size_t            rx_need_ = 0;

    std::size_t read_size() const {
        if (rx_need_ > rx_.size())
            return (std::min)(rx_need_ - rx_.size(), kMaxEagerReserve);
        return kRecvChunk;
    }

    void process_blocks() {
        rx_need_ = 0;
        while (!rx_.empty()) {
            const auto b = framer::try_take_block(librats::to_uint8(rx_.data()).data(), rx_.size());
            if (b.status == framer::Block::Incomplete) {
                rx_need_ = b.needed;
                break;
            }
            if (b.status == framer::Block::Error) break;
            consume_body(b.body.data(), b.body.size());
            rx_.consume(b.consumed);
        }
    }

    void on_readable(mock::RxKernel& k) {
        while (true) {
            const std::span<uint8_t> into = librats::to_uint8(rx_.prepare(read_size()));
            const std::ptrdiff_t   n     = k.recv(into.data(), into.size());
            if (n < 0) break;  // EWOULDBLOCK
            rx_.commit(std::size_t(n));
            process_blocks();
            if (std::size_t(n) < into.size()) break;  // kernel buffer drained
        }
    }

    std::size_t capacity() const { return rx_.capacity(); }
};

// ── BitTorrent: the OLD read loop (PeerConnection::do_read @5d64343^) ─────────

static inline std::uint32_t read_u32_be(const uint8_t* p) {
    return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) |
           (std::uint32_t(p[2]) << 8) | std::uint32_t(p[3]);
}

struct BtRxOld {
    static constexpr std::size_t kRecvChunk = 64 * 1024;

    librats_legacy::ReceiveBuffer rx_;  // default 4096

    void parse() {
        while (rx_.size() >= 4) {
            const std::uint32_t len = read_u32_be(rx_.data());
            if (rx_.size() < std::size_t(4) + len) break;
            if (len == 0) {
                rx_.consume(4);
                continue;
            }
            consume_body(rx_.data() + 5, len - 1);
            rx_.consume(std::size_t(4) + len);
        }
    }

    void on_readable(mock::RxKernel& k) {
        for (;;) {
            rx_.ensure_space(kRecvChunk);
            const std::ptrdiff_t n = k.recv(rx_.write_ptr(), rx_.write_space());
            if (n > 0) {
                rx_.received(std::size_t(n));
                continue;
            }
            break;
        }
        parse();
        if (rx_.empty()) rx_.clear();
        else if (rx_.front_waste() > (1u << 20)) rx_.normalize();
    }

    std::size_t capacity() const { return rx_.capacity(); }
};

// ── BitTorrent: the NEW read loop (PeerConnection::do_read @5d64343) ──────────

struct BtRxNew {
    static constexpr std::size_t kRecvChunk       = 64 * 1024;
    static constexpr std::size_t kMaxEagerReserve = 1024 * 1024;

    degitx::net::ReceiveBuffer rx_;
    std::size_t            rx_need_ = 0;

    std::size_t read_size() const {
        if (rx_need_ > rx_.size())
            return (std::min)(rx_need_ - rx_.size(), kMaxEagerReserve);
        return kRecvChunk;
    }

    void parse() {
        rx_need_ = 0;
        while (rx_.size() >= 4) {
            const std::uint32_t len = read_u32_be(librats::to_uint8(rx_.data()).data());
            if (rx_.size() < std::size_t(4) + len) {
                rx_need_ = std::size_t(4) + len;
                break;
            }
            if (len == 0) {
                rx_.consume(4);
                continue;
            }
            consume_body(librats::to_uint8(rx_.data()).data() + 5, len - 1);
            rx_.consume(std::size_t(4) + len);
        }
    }

    void on_readable(mock::RxKernel& k) {
        for (;;) {
            const std::span<uint8_t> into = librats::to_uint8(rx_.prepare(read_size()));
            const std::ptrdiff_t   n     = k.recv(into.data(), into.size());
            if (n < 0) return;
            rx_.commit(std::size_t(n));
            parse();
            if (std::size_t(n) < into.size()) return;
        }
    }

    std::size_t capacity() const { return rx_.capacity(); }
};

// ── The event loop: bursts arrive, the driver drains ─────────────────────────

/// Replay `w` through `d`, handing the kernel `burst` bytes at a time (one
/// readable event per burst). Returns the peak capacity the buffer reached.
template <typename Driver>
std::size_t replay(Driver& d, mock::RxKernel& k, const std::vector<uint8_t>& w,
                   std::size_t burst) {
    std::size_t peak = 0;
    std::size_t off  = 0;
    while (off < w.size()) {
        const std::size_t n = (std::min)(burst, w.size() - off);
        k.deliver(w.data() + off, n);
        off += n;
        d.on_readable(k);
        peak = (std::max)(peak, d.capacity());
    }
    return peak;
}

// ── Scenarios ────────────────────────────────────────────────────────────────

struct Scenario {
    const char*          title;
    const char*          key;
    std::vector<uint8_t> w;
    std::size_t          burst;  ///< bytes per readable event
};

/// Time replaying the wire through a fresh driver, then count one instrumented
/// replay: recv() calls, allocations, churn, and the capacity it peaked at and
/// still holds once the wire goes quiet.
template <typename Driver>
void replay_run(bench::Bench& b, const char* variant, const Scenario& s) {
    bench::Result& r = b.run(variant, [&] {
        mock::RxKernel k;
        Driver         d;
        replay(d, k, s.w, s.burst);
    });
    if (!r.active()) return;

    mock::RxKernel k;
    track::Stats   mem;
    std::size_t    peak = 0, end = 0;
    {
        track::Scope scope(mem);
        Driver       d;
        peak = replay(d, k, s.w, s.burst);
        end  = d.capacity();
    }
    r.counter("recv", double(k.c.calls))
        .counter("allocs", double(mem.allocs))
        .counter("churn", double(mem.bytes), bench::Unit::Bytes)
        .counter("peak_cap", double(peak), bench::Unit::Bytes)
        .counter("end_cap", double(end), bench::Unit::Bytes);
}

/// What the buffer holds after the reactor's idle sweep has visited it `ticks`
/// times. The old buffer has no sweep: it keeps its high-water mark for good.
std::size_t after_idle(MeshRxOld& d, int) { return d.capacity(); }
std::size_t after_idle(MeshRxNew& d, int ticks) {
    for (int i = 0; i < ticks; ++i) d.rx_.decay();  // Reactor's 10 s maintenance sweep
    return d.capacity();
}

/// Feed `steps` (wire, burst) in order, then let the connection sit idle for
/// eight sweeps. Counts the capacity after the traffic and after the silence.
template <typename Driver>
void decay_run(bench::Bench& b, const char* variant,
               const std::vector<std::pair<const std::vector<uint8_t>*, std::size_t>>& steps) {
    auto scenario = [&](std::size_t* busy) {
        mock::RxKernel k;
        Driver         d;
        for (const auto& [w, burst] : steps) replay(d, k, *w, burst);
        if (busy) *busy = d.capacity();
        return after_idle(d, 8);
    };
    bench::Result& r = b.run(variant, [&] { scenario(nullptr); });
    if (!r.active()) return;
    std::size_t busy = 0;
    const std::size_t idle = scenario(&busy);
    r.counter("busy_cap", double(busy), bench::Unit::Bytes)
        .counter("idle_cap", double(idle), bench::Unit::Bytes);
}

int main(int argc, char** argv) {
    bench::init(argc, argv);

    const auto mesh_big   = wire::mesh({4 * 1024 * 1024});
    const auto mesh_mixed = [] {  // a big blob, then chatter
        auto a = wire::mesh({2 * 1024 * 1024});
        auto b = wire::mesh(wire::repeat(200, 256));
        a.insert(a.end(), b.begin(), b.end());
        return a;
    }();

    std::vector<std::pair<uint8_t, std::size_t>> pieces;
    for (int i = 0; i < 256; ++i) pieces.emplace_back(7 /*piece*/, 8 + 16 * 1024);
    std::vector<std::pair<uint8_t, std::size_t>> bfchat;
    bfchat.emplace_back(5 /*bitfield*/, 512 * 1024);
    for (int i = 0; i < 400; ++i) bfchat.emplace_back(4 /*have*/, 4);

    const std::vector<Scenario> scen = {
        {"mesh · 512 x 200 B, 16 KiB per event", "mesh_200b", wire::mesh(wire::repeat(512, 200)), 16 * 1024},
        {"mesh · 256 x 1400 B, 16 KiB per event", "mesh_1400b", wire::mesh(wire::repeat(256, 1400)), 16 * 1024},
        {"mesh · one 4 MiB blob, 64 KiB per event", "mesh_4mib", mesh_big, 64 * 1024},
        {"mesh · one 4 MiB blob, 1500 B per event", "mesh_4mib_dribble", mesh_big, 1500},
        {"mesh · 2 MiB blob then chatter", "mesh_2mib_chatter", mesh_mixed, 64 * 1024},
        {"bt · 256 x 16 KiB pieces", "bt_pieces", wire::bt(pieces), 64 * 1024},
        {"bt · 512 KiB bitfield + 400 HAVEs", "bt_bitfield", wire::bt(bfchat), 64 * 1024},
    };

    bench::banner("Receive path — the read loops before and after 5d64343",
                  "socket mocked, so recv() and allocation counts are exact; a real recv() adds ~1 us each");
    bench::Bench b;
    b.config().min_time = 0.35;

    for (const Scenario& s : scen) {
        b.group(s.title, std::string("recv/") + s.key).bytes(double(s.w.size()));
        if (s.key[0] == 'b') {
            replay_run<BtRxOld>(b, "old", s);
            replay_run<BtRxNew>(b, "new", s);
        } else {
            replay_run<MeshRxOld>(b, "old", s);
            replay_run<MeshRxNew>(b, "new", s);
        }
    }

    // A peer sends one big message, then falls silent.
    const auto chatter = wire::mesh(wire::repeat(20, 256));
    const std::vector<std::pair<const std::vector<uint8_t>*, std::size_t>> burst = {
        {&chatter, 16 * 1024}, {&mesh_big, 64 * 1024}, {&chatter, 16 * 1024}};
    b.group("Decay · one 4 MiB message, then 8 idle sweeps", "decay/burst");
    decay_run<MeshRxOld>(b, "old", burst);
    decay_run<MeshRxNew>(b, "new", burst);

    // A peer declares a 4 MiB block, sends 16 KiB of it and stalls: nothing is
    // parseable, so only the idle sweep can give the eager reserve back.
    const std::vector<uint8_t> sliver(mesh_big.begin(), mesh_big.begin() + 16 * 1024);
    const std::vector<std::pair<const std::vector<uint8_t>*, std::size_t>> stalled = {{&sliver, 16 * 1024}};
    b.group("Decay · a 4 MiB block stalls after 16 KiB", "decay/stalled");
    decay_run<MeshRxOld>(b, "old", stalled);
    decay_run<MeshRxNew>(b, "new", stalled);

    b.report();
    bench::do_not_optimize(g_sink);
    return 0;
}
