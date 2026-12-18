// ─────────────────────────────────────────────────────────────────────────────
//  bench_crypto — librats' crypto vs the noise-c reference it was once ported from.
//
//  Since step 1.3 of the migration every primitive librats runs is degitx
//  libdegitx's: SHA-2, BLAKE2, ChaCha20 (with AVX2 / SSE2 / NEON where the CPU has
//  them), Poly1305, ChaCha20-Poly1305 and X25519. The "librats" rows measure
//  exactly that; the "noisec" rows are the reference sources (compiled from
//  source at -O3, symbol-isolated behind `nc_*`, see baseline/noisec.h) the old
//  in-tree copies were taken from, so the ratio is what the move to libdegitx
//  changed. The AEAD rows compare against the equivalent construction over the
//  reference primitives, at a transport message's size and at 8 KiB.
// ─────────────────────────────────────────────────────────────────────────────
#include "framework/bench.h"
#include "baseline/noisec.h"

#include <degitx/crypto/blake2.hpp>
#include <degitx/crypto/chacha20.hpp>
#include <degitx/crypto/chacha20_poly1305.hpp>
#include <degitx/crypto/poly1305.hpp>
#include <degitx/crypto/sha256.hpp>
#include <degitx/crypto/sha512.hpp>
#include <degitx/crypto/x25519.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

using bench::do_not_optimize;

int main(int argc, char** argv) {
    bench::init(argc, argv);

    constexpr size_t N = 8192;  // payload for the bulk primitives
    constexpr size_t kSmall = 64;  // a small transport message
    std::vector<uint8_t> in(N), out(N + 16);
    for (size_t i = 0; i < N; i++) in[i] = (uint8_t)(i * 131 + 7);
    const auto in_bytes = std::as_bytes(std::span{in});
    const auto out_bytes = std::as_writable_bytes(std::span{out});

    uint8_t key[32], nonce[12], iv[8], counter[8] = {0};
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 12; i++) nonce[i] = 0;              // Noise nonce: zero counter
    for (int i = 0; i < 8; i++)  iv[i] = (uint8_t)(i + 100);
    const auto key_bytes = std::as_bytes(std::span<const uint8_t, 32>{key});
    const auto nonce_bytes = std::as_bytes(std::span<const uint8_t, 12>{nonce});
    // ChaCha20 with the reference's 8-byte iv as the last 8 nonce bytes and a zero
    // counter: the same keystream as nc_chacha20 below.
    std::array<std::byte, 12> chacha_nonce{};
    std::memcpy(chacha_nonce.data() + 4, iv, 8);

    uint8_t h32[32], h64[64], mac[16], pub[32];

    bench::banner("librats crypto (libdegitx) vs the noise-c reference",
                  "same algorithms, different code: above 1.00x on the noisec rows is libdegitx's lead");
    bench::Bench b;
    b.config().min_time = 0.6;
    b.config().rounds   = 9;

    b.group("SHA-256 · 8 KiB", "sha256/8k").bytes(N);
    b.run("librats", [&]{ auto d = degitx::crypto::Sha256::hash(in_bytes);
                          std::memcpy(h32, d.data(), d.size()); do_not_optimize(h32); });
    b.run("noisec",  [&]{ nc_sha256(h32, in.data(), N);        do_not_optimize(h32); });

    b.group("SHA-512 · 8 KiB", "sha512/8k").bytes(N);
    b.run("librats", [&]{ auto d = degitx::crypto::Sha512::hash(in_bytes);
                          std::memcpy(h64, d.data(), d.size()); do_not_optimize(h64); });
    b.run("noisec",  [&]{ nc_sha512(h64, in.data(), N);        do_not_optimize(h64); });

    b.group("BLAKE2b · 8 KiB", "blake2b/8k").bytes(N);
    b.run("librats", [&]{ auto d = degitx::crypto::Blake2b::hash(in_bytes);
                          std::memcpy(h64, d.data(), d.size()); do_not_optimize(h64); });
    b.run("noisec",  [&]{ nc_blake2b(h64, in.data(), N); do_not_optimize(h64); });

    b.group("BLAKE2s · 8 KiB", "blake2s/8k").bytes(N);
    b.run("librats", [&]{ auto d = degitx::crypto::Blake2s::hash(in_bytes);
                          std::memcpy(h32, d.data(), d.size()); do_not_optimize(h32); });
    b.run("noisec",  [&]{ nc_blake2s(h32, in.data(), N); do_not_optimize(h32); });

    b.group("ChaCha20 · 8 KiB", "chacha20/8k").bytes(N);
    b.run("librats", [&]{ degitx::crypto::ChaCha20 cipher(key_bytes, chacha_nonce);
                          cipher.apply(in_bytes, out_bytes.first(N)); do_not_optimize(out[0]); });
    b.run("noisec",  [&]{ nc_chacha20(out.data(), in.data(), N, key, iv, counter);
                          do_not_optimize(out[0]); });

    b.group("Poly1305 · 8 KiB", "poly1305/8k").bytes(N);
    b.run("librats", [&]{ auto t = degitx::crypto::Poly1305::compute(key_bytes, in_bytes);
                          std::memcpy(mac, t.data(), t.size()); do_not_optimize(mac); });
    b.run("noisec",  [&]{ nc_poly1305(mac, in.data(), N, key);        do_not_optimize(mac); });

    const degitx::crypto::ChaCha20Poly1305 aead(key_bytes);
    b.group("ChaCha20-Poly1305 seal · 8 KiB", "chachapoly_seal/8k").bytes(N);
    b.run("librats", [&]{ aead.seal(nonce_bytes, {}, in_bytes, out_bytes);
                          do_not_optimize(out[0]); });
    b.run("noisec",  [&]{ nc_chachapoly_encrypt(key, nonce, nullptr, 0, in.data(), N, out.data());
                          do_not_optimize(out[0]); });

    b.group("ChaCha20-Poly1305 seal · 64 B", "chachapoly_seal/64").bytes(kSmall);
    b.run("librats", [&]{ aead.seal(nonce_bytes, {}, in_bytes.first(kSmall),
                                    out_bytes.first(kSmall + 16));
                          do_not_optimize(out[0]); });
    b.run("noisec",  [&]{ nc_chachapoly_encrypt(key, nonce, nullptr, 0, in.data(), kSmall,
                                                out.data());
                          do_not_optimize(out[0]); });

    // Outputs chained so each op depends on the last; a Noise_XX handshake does
    // four of these per side (plus one for the ephemeral key).
    static const uint8_t kBasePoint[32] = {9};
    uint8_t sk[32]; memcpy(sk, key, 32);
    b.group("X25519 scalar multiplication", "x25519").items(1);
    b.run("librats", [&]{ auto p = degitx::crypto::X25519::multiply(
                              std::as_bytes(std::span<const uint8_t, 32>{sk}),
                              std::as_bytes(std::span<const uint8_t, 32>{kBasePoint}));
                          std::memcpy(pub, p.data(), p.size());
                          sk[0] = pub[0]; do_not_optimize(pub); });
    b.run("noisec",  [&]{ nc_curve25519(pub, sk, kBasePoint);
                          sk[0] = pub[0]; do_not_optimize(pub); });
    return 0;
}
