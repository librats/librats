/*
 * Noise Protocol implementation for librats
 * Implements Noise_XX_25519_ChaChaPoly_SHA256
 */

#include "librats/crypto/noise.h"
#include "librats/core/log.h"

#include <degitx/core/encoding.hpp>
#include <degitx/crypto/chacha20_poly1305.hpp>
#include <degitx/crypto/hkdf.hpp>
#include <degitx/crypto/hmac.hpp>
#include <degitx/crypto/memory.hpp>
#include <degitx/crypto/sha256.hpp>
#include <degitx/crypto/x25519.hpp>
#include <degitx/sys/random.hpp>

#include <array>
#include <cstring>
#include <span>
#include <string_view>

// Noise Protocol logging macros

namespace librats {

/* Helper to format public key prefix for logging (first 8 hex chars) */
static std::string format_key_prefix(const uint8_t* key) {
    return degitx::hex_encode(std::as_bytes(std::span{key, 4}));
}

/* Secure memory zeroing: libdegitx's, which the optimizer cannot remove */
static void secure_zero(void* ptr, size_t len) {
    degitx::crypto::secure_zero(std::span{static_cast<std::byte*>(ptr), len});
}

/* Key material from the OS (BCryptGenRandom, getrandom, arc4random_buf) */
static void generate_random_bytes(uint8_t* output, size_t len) {
    degitx::sys::secure_random(std::as_writable_bytes(std::span{output, len}));
}

/* HKDF(chaining_key, input_key_material) with two outputs (Noise rev. 34, section 4.3): RFC 5869
 * extract with the chaining key as salt, then expand with empty info. */
static void noise_hkdf2(const uint8_t chaining_key[NOISE_HASH_SIZE], const uint8_t* ikm,
                        size_t ikm_len, uint8_t out1[NOISE_HASH_SIZE],
                        uint8_t out2[NOISE_HASH_SIZE]) {
    std::array<std::byte, 2 * NOISE_HASH_SIZE> okm{};
    const degitx::Status derived = degitx::crypto::hkdf<degitx::crypto::Sha256>(
        std::as_bytes(std::span{chaining_key, NOISE_HASH_SIZE}),
        std::as_bytes(std::span{ikm, ikm_len}), {}, okm);
    // Its only failure is an output longer than 255 hash lengths; this one is two.
    static_cast<void>(derived);
    memcpy(out1, okm.data(), NOISE_HASH_SIZE);
    memcpy(out2, okm.data() + NOISE_HASH_SIZE, NOISE_HASH_SIZE);
    degitx::crypto::secure_zero(okm);
}

/* Bytes of a buffer, for libdegitx's crypto (which takes std::byte). */
static std::span<const std::byte> bytes_of(const uint8_t* data, size_t len) {
    return std::as_bytes(std::span{data, len});
}
static std::span<std::byte> writable_bytes_of(uint8_t* data, size_t len) {
    return std::as_writable_bytes(std::span{data, len});
}
static std::span<const std::byte, NOISE_DH_SIZE> key_bytes(const uint8_t* key) {
    return std::as_bytes(std::span<const uint8_t, NOISE_DH_SIZE>{key, NOISE_DH_SIZE});
}

/* The AEAD of a cipher key. Constructing one copies the key: that is all the key
 * setup ChaCha20-Poly1305 has, so one is made per message. */
static degitx::crypto::ChaCha20Poly1305 aead_of(const uint8_t key[NOISE_KEY_SIZE]) {
    return degitx::crypto::ChaCha20Poly1305(key_bytes(key));
}

/* Create 12-byte nonce from 64-bit counter */
static void make_nonce(uint8_t nonce[12], uint64_t n) {
    memset(nonce, 0, 4);
    nonce[4] = static_cast<uint8_t>(n);
    nonce[5] = static_cast<uint8_t>(n >> 8);
    nonce[6] = static_cast<uint8_t>(n >> 16);
    nonce[7] = static_cast<uint8_t>(n >> 24);
    nonce[8] = static_cast<uint8_t>(n >> 32);
    nonce[9] = static_cast<uint8_t>(n >> 40);
    nonce[10] = static_cast<uint8_t>(n >> 48);
    nonce[11] = static_cast<uint8_t>(n >> 56);
}

/* ========== NoiseCipherState Implementation ========== */

NoiseCipherState::NoiseCipherState() : nonce_(0), has_key_(false) {
    memset(key_, 0, NOISE_KEY_SIZE);
}

NoiseCipherState::~NoiseCipherState() {
    clear();
}

void NoiseCipherState::initialize_key(const uint8_t key[NOISE_KEY_SIZE]) {
    memcpy(key_, key, NOISE_KEY_SIZE);
    nonce_ = 0;
    has_key_ = true;
    DEGITX_LOG_DEBUG(kLogNoise, "CipherState key initialized, nonce reset to 0");
}

size_t NoiseCipherState::encrypt_with_ad(
    const uint8_t* ad, size_t ad_len,
    const uint8_t* plaintext, size_t pt_len,
    uint8_t* ciphertext
) {
    if (!has_key_) {
        /* If no key, just copy plaintext (for initial handshake messages) */
        memcpy(ciphertext, plaintext, pt_len);
        DEGITX_LOG_DEBUG(kLogNoise, "Encrypt passthrough (no key): {} bytes", pt_len);
        return pt_len;
    }
    
    uint8_t nonce[12];
    make_nonce(nonce, nonce_);
    const size_t ct_len = pt_len + NOISE_TAG_SIZE;
    aead_of(key_).seal(std::as_bytes(std::span{nonce}), bytes_of(ad, ad_len),
                       bytes_of(plaintext, pt_len), writable_bytes_of(ciphertext, ct_len));
    nonce_++;
    DEGITX_LOG_DEBUG(kLogNoise, "Encrypted {} bytes -> {} bytes (nonce: {})", pt_len, ct_len,
                     nonce_);
    return ct_len;
}

size_t NoiseCipherState::decrypt_with_ad(
    const uint8_t* ad, size_t ad_len,
    const uint8_t* ciphertext, size_t ct_len,
    uint8_t* plaintext
) {
    if (!has_key_) {
        /* If no key, just copy ciphertext */
        memcpy(plaintext, ciphertext, ct_len);
        DEGITX_LOG_DEBUG(kLogNoise, "Decrypt passthrough (no key): {} bytes", ct_len);
        return ct_len;
    }
    
    if (ct_len < NOISE_TAG_SIZE) {
        DEGITX_LOG_ERROR(kLogNoise, "Ciphertext too small: {} bytes (min: {})", ct_len,
                         NOISE_TAG_SIZE);
        return NOISE_DECRYPT_FAILED;
    }

    uint8_t nonce[12];
    make_nonce(nonce, nonce_);

    /* A valid decryption may yield 0 bytes (an empty authenticated payload). */
    const size_t pt_len = ct_len - NOISE_TAG_SIZE;
    if (aead_of(key_).open(std::as_bytes(std::span{nonce}), bytes_of(ad, ad_len),
                           bytes_of(ciphertext, ct_len), writable_bytes_of(plaintext, pt_len))) {
        nonce_++;
        DEGITX_LOG_DEBUG(kLogNoise, "Decrypted {} bytes -> {} bytes (nonce: {})", ct_len, pt_len,
                         nonce_);
        return pt_len;
    }
    DEGITX_LOG_ERROR(kLogNoise, "Decryption failed for {} bytes - authentication failed", ct_len);
    return NOISE_DECRYPT_FAILED;
}

void NoiseCipherState::seal(uint64_t nonce, const uint8_t* ad, size_t ad_len,
                            uint8_t* data, size_t len) const {
    uint8_t n[12];
    make_nonce(n, nonce);
    /* In place: the ciphertext over the plaintext, the tag after it. */
    aead_of(key_).seal(std::as_bytes(std::span{n}), bytes_of(ad, ad_len), bytes_of(data, len),
                       writable_bytes_of(data, len + NOISE_TAG_SIZE));
}

size_t NoiseCipherState::open(uint64_t nonce, const uint8_t* ad, size_t ad_len,
                              uint8_t* data, size_t len) const {
    if (len < NOISE_TAG_SIZE) {
        return NOISE_DECRYPT_FAILED;
    }
    uint8_t n[12];
    make_nonce(n, nonce);
    const size_t pt_len = len - NOISE_TAG_SIZE;
    return aead_of(key_).open(std::as_bytes(std::span{n}), bytes_of(ad, ad_len), bytes_of(data, len),
                              writable_bytes_of(data, pt_len))
               ? pt_len
               : NOISE_DECRYPT_FAILED;
}

void NoiseCipherState::derive(const char* label, uint8_t out[NOISE_KEY_SIZE]) const {
    auto tag = degitx::crypto::Hmac<degitx::crypto::Sha256>::compute(
        std::as_bytes(std::span{key_, NOISE_KEY_SIZE}),
        std::as_bytes(std::span{label, strlen(label)}));
    memcpy(out, tag.data(), NOISE_KEY_SIZE);
    degitx::crypto::secure_zero(tag);
}

void NoiseCipherState::take(NoiseCipherState& other) {
    memcpy(key_, other.key_, NOISE_KEY_SIZE);
    nonce_   = other.nonce_;
    has_key_ = other.has_key_;
    other.clear();
}

void NoiseCipherState::clear() {
    secure_zero(key_, NOISE_KEY_SIZE);
    nonce_ = 0;
    has_key_ = false;
}

/* ========== NoiseSymmetricState Implementation ========== */

NoiseSymmetricState::NoiseSymmetricState() {
    memset(ck_, 0, NOISE_HASH_SIZE);
    memset(h_, 0, NOISE_HASH_SIZE);
}

NoiseSymmetricState::~NoiseSymmetricState() {
    clear();
}

void NoiseSymmetricState::initialize_symmetric(const char* protocol_name) {
    size_t name_len = strlen(protocol_name);
    
    if (name_len <= NOISE_HASH_SIZE) {
        /* If protocol name fits in hash size, pad with zeros */
        memset(h_, 0, NOISE_HASH_SIZE);
        memcpy(h_, protocol_name, name_len);
    } else {
        /* Otherwise, hash the protocol name */
        const auto digest = degitx::crypto::Sha256::hash(std::string_view{protocol_name, name_len});
        memcpy(h_, digest.data(), NOISE_HASH_SIZE);
    }
    
    /* ck = h */
    memcpy(ck_, h_, NOISE_HASH_SIZE);
    
    DEGITX_LOG_DEBUG(kLogNoise, "SymmetricState initialized with protocol: {}", protocol_name);
}

void NoiseSymmetricState::mix_key(const uint8_t* input_key_material, size_t len) {
    uint8_t temp_k[NOISE_KEY_SIZE];
    
    /* HKDF(ck, input_key_material) -> (new_ck, temp_k) */
    noise_hkdf2(ck_, input_key_material, len, ck_, temp_k);
    
    /* Initialize cipher with temp_k */
    cipher_.initialize_key(temp_k);
    
    secure_zero(temp_k, NOISE_KEY_SIZE);
    
    DEGITX_LOG_DEBUG(kLogNoise, "MixKey: derived new chaining key and cipher key from {} bytes",
                     len);
}

void NoiseSymmetricState::mix_hash(const uint8_t* data, size_t len) {
    /* h = SHA256(h || data) */
    degitx::crypto::Sha256 hash;
    hash.update(std::as_bytes(std::span{h_, NOISE_HASH_SIZE}));
    hash.update(std::as_bytes(std::span{data, len}));
    const auto digest = hash.finish();
    memcpy(h_, digest.data(), NOISE_HASH_SIZE);
    
    DEGITX_LOG_DEBUG(kLogNoise, "MixHash: mixed {} bytes into handshake hash", len);
}

size_t NoiseSymmetricState::encrypt_and_hash(const uint8_t* plaintext, size_t pt_len, uint8_t* ciphertext) {
    size_t ct_len;
    
    /* Encrypt with h as AD */
    ct_len = cipher_.encrypt_with_ad(h_, NOISE_HASH_SIZE, plaintext, pt_len, ciphertext);
    
    /* Mix ciphertext into hash */
    mix_hash(ciphertext, ct_len);
    
    return ct_len;
}

size_t NoiseSymmetricState::decrypt_and_hash(const uint8_t* ciphertext, size_t ct_len, uint8_t* plaintext, size_t plaintext_cap) {
    /* Bound the write before touching `plaintext`. A keyed decrypt yields
     * ct_len - NOISE_TAG_SIZE bytes; a passthrough copy (no key) yields ct_len.
     * Refuse anything that would overflow the caller's buffer — this is the
     * guard against an oversized handshake message smashing a fixed-size
     * payload buffer (the ciphertext length is attacker-controlled). */
    const size_t pt_max = cipher_has_key()
        ? (ct_len >= NOISE_TAG_SIZE ? ct_len - NOISE_TAG_SIZE : 0)
        : ct_len;
    if (pt_max > plaintext_cap) {
        DEGITX_LOG_ERROR(kLogNoise, "decrypt_and_hash: plaintext {} exceeds output buffer "
                         "capacity {}", pt_max, plaintext_cap);
        return NOISE_DECRYPT_FAILED;
    }

    /* Save ciphertext for mixing (before decryption modifies anything) */
    /* Mix ciphertext into hash first */
    uint8_t h_backup[NOISE_HASH_SIZE];
    memcpy(h_backup, h_, NOISE_HASH_SIZE);
    mix_hash(ciphertext, ct_len);
    
    /* Decrypt with old h as AD */
    size_t pt_len = cipher_.decrypt_with_ad(h_backup, NOISE_HASH_SIZE, ciphertext, ct_len, plaintext);
    
    secure_zero(h_backup, NOISE_HASH_SIZE);
    
    return pt_len;
}

void NoiseSymmetricState::split(NoiseCipherState& c1, NoiseCipherState& c2) {
    uint8_t temp_k1[NOISE_KEY_SIZE];
    uint8_t temp_k2[NOISE_KEY_SIZE];
    
    /* HKDF(ck, empty) -> (temp_k1, temp_k2) */
    noise_hkdf2(ck_, nullptr, 0, temp_k1, temp_k2);
    
    c1.initialize_key(temp_k1);
    c2.initialize_key(temp_k2);
    
    secure_zero(temp_k1, NOISE_KEY_SIZE);
    secure_zero(temp_k2, NOISE_KEY_SIZE);
    
    DEGITX_LOG_DEBUG(kLogNoise, "SymmetricState split into two transport CipherStates");
}

void NoiseSymmetricState::clear() {
    secure_zero(ck_, NOISE_HASH_SIZE);
    secure_zero(h_, NOISE_HASH_SIZE);
    cipher_.clear();
}

/* ========== NoiseHandshakeState Implementation ========== */

NoiseHandshakeState::NoiseHandshakeState()
    : is_initiator_(false)
    , message_index_(0)
    , handshake_complete_(false)
    , initialized_(false)
{
}

NoiseHandshakeState::~NoiseHandshakeState() {
    clear();
}

void NoiseHandshakeState::generate_ephemeral() {
    /* Any 32 bytes are an X25519 private key: X25519 clamps them itself. */
    generate_random_bytes(e_.private_key, NOISE_DH_SIZE);
    const auto public_key = degitx::crypto::X25519::public_key(key_bytes(e_.private_key));
    memcpy(e_.public_key, public_key.data(), NOISE_DH_SIZE);
    e_.has_keys = true;
    
    DEGITX_LOG_DEBUG(kLogNoise, "Generated ephemeral keypair (pub: {}...)",
                     format_key_prefix(e_.public_key));
}

bool NoiseHandshakeState::mix_dh(const uint8_t* local_private, const uint8_t* remote_public) {
    /* A peer key of small order makes the result all zeros whatever our key is
     * (RFC 7748 §6.1): the DH would then contribute nothing a third party could
     * not compute, and a static key like that is an identity nobody holds. */
    auto shared = degitx::crypto::X25519::shared_secret(key_bytes(local_private), key_bytes(remote_public));
    if (!shared) {
        DEGITX_LOG_ERROR(kLogNoise, "DH refused: remote key {}... has small order",
                         format_key_prefix(remote_public));
        return false;
    }
    symmetric_.mix_key(reinterpret_cast<const uint8_t*>(shared->data()), NOISE_DH_SIZE);
    degitx::crypto::secure_zero(*shared);
    DEGITX_LOG_DEBUG(kLogNoise, "DH exchange performed with remote key: {}...",
                     format_key_prefix(remote_public));
    return true;
}

size_t NoiseHandshakeState::write_e(uint8_t* out) {
    if (!e_.has_keys) {
        generate_ephemeral();
    }
    
    memcpy(out, e_.public_key, NOISE_DH_SIZE);
    symmetric_.mix_hash(e_.public_key, NOISE_DH_SIZE);
    
    DEGITX_LOG_DEBUG(kLogNoise, "Wrote ephemeral public key: {}...",
                     format_key_prefix(e_.public_key));
    return NOISE_DH_SIZE;
}

size_t NoiseHandshakeState::write_s(uint8_t* out) {
    /* Encrypt static public key */
    size_t len = symmetric_.encrypt_and_hash(s_.public_key, NOISE_DH_SIZE, out);
    DEGITX_LOG_DEBUG(kLogNoise, "Wrote encrypted static public key: {}... ({} bytes)",
                     format_key_prefix(s_.public_key), len);
    return len;
}

size_t NoiseHandshakeState::read_e(const uint8_t* in, size_t len) {
    if (len < NOISE_DH_SIZE) {
        DEGITX_LOG_ERROR(kLogNoise, "Read ephemeral failed: input too short ({} < {})", len,
                         NOISE_DH_SIZE);
        return 0;
    }
    
    memcpy(re_.public_key, in, NOISE_DH_SIZE);
    re_.has_keys = true;
    symmetric_.mix_hash(re_.public_key, NOISE_DH_SIZE);
    
    DEGITX_LOG_DEBUG(kLogNoise, "Read remote ephemeral public key: {}...",
                     format_key_prefix(re_.public_key));
    return NOISE_DH_SIZE;
}

size_t NoiseHandshakeState::read_s(const uint8_t* in, size_t len) {
    size_t expected_len = NOISE_DH_SIZE;
    
    /* If cipher has key, expect encrypted (with tag) */
    if (symmetric_.cipher_has_key()) {
        expected_len += NOISE_TAG_SIZE;
    }
    
    if (len < expected_len) {
        DEGITX_LOG_ERROR(kLogNoise, "Read static failed: input too short ({} < {})", len,
                         expected_len);
        return 0;
    }
    
    size_t pt_len = symmetric_.decrypt_and_hash(in, expected_len, rs_.public_key, NOISE_DH_SIZE);
    if (pt_len != NOISE_DH_SIZE) {
        DEGITX_LOG_ERROR(kLogNoise, "Read static failed: decryption returned {} bytes (expected "
                         "{})", pt_len, NOISE_DH_SIZE);
        return 0;
    }
    
    rs_.has_keys = true;
    DEGITX_LOG_DEBUG(kLogNoise, "Read remote static public key: {}...",
                     format_key_prefix(rs_.public_key));
    return expected_len;
}

NoiseError NoiseHandshakeState::initialize(
    bool is_initiator,
    const NoiseKeyPair* static_keypair,
    const uint8_t* prologue,
    size_t prologue_len
) {
    is_initiator_ = is_initiator;
    message_index_ = 0;
    handshake_complete_ = false;
    
    DEGITX_LOG_DEBUG(kLogNoise, "HandshakeState initializing as {}",
                     (is_initiator ? "initiator" : "responder"));
    
    /* Initialize symmetric state with protocol name */
    symmetric_.initialize_symmetric(NOISE_PROTOCOL_NAME);
    
    /* Mix in the prologue unconditionally. Per the Noise spec MixHash(prologue) is
     * always applied — an empty prologue is still hashed (over zero bytes), which
     * alters the handshake hash, so both peers must do it whether or not one is set. */
    {
        static const uint8_t empty = 0;
        symmetric_.mix_hash(prologue != nullptr ? prologue : &empty, prologue_len);
        DEGITX_LOG_DEBUG(kLogNoise, "Mixed prologue into handshake hash: {} bytes", prologue_len);
    }
    
    /* Set up static key pair */
    if (static_keypair != nullptr && static_keypair->has_keys) {
        memcpy(s_.private_key, static_keypair->private_key, NOISE_DH_SIZE);
        memcpy(s_.public_key, static_keypair->public_key, NOISE_DH_SIZE);
        s_.has_keys = true;
        DEGITX_LOG_DEBUG(kLogNoise, "Using provided static keypair (pub: {}...)",
                         format_key_prefix(s_.public_key));
    } else {
        /* Generate new static key pair */
        noise_generate_keypair(s_);
        DEGITX_LOG_DEBUG(kLogNoise, "Generated new static keypair (pub: {}...)",
                         format_key_prefix(s_.public_key));
    }
    
    initialized_ = true;
    DEGITX_LOG_DEBUG(kLogNoise, "HandshakeState initialized successfully");
    return NoiseError::OK;
}

NoiseError NoiseHandshakeState::write_message(
    const uint8_t* payload, size_t payload_len,
    uint8_t* message_out, size_t* message_out_len
) {
    if (!initialized_) {
        DEGITX_LOG_ERROR(kLogNoise, "write_message called on uninitialized handshake state");
        return NoiseError::INVALID_STATE;
    }
    
    if (handshake_complete_) {
        DEGITX_LOG_ERROR(kLogNoise, "write_message called but handshake already complete");
        return NoiseError::HANDSHAKE_ALREADY_COMPLETE;
    }
    
    DEGITX_LOG_DEBUG(kLogNoise, "Writing handshake message {} ({})", message_index_,
                     (is_initiator_ ? "initiator" : "responder"));
    
    size_t offset = 0;
    size_t max_len = *message_out_len;
    
    /*
     * XX Pattern:
     *   -> e                           (message 0, initiator)
     *   <- e, ee, s, es                (message 1, responder)
     *   -> s, se                       (message 2, initiator)
     */
    
    if (is_initiator_) {
        if (message_index_ == 0) {
            /* -> e */
            if (max_len < NOISE_DH_SIZE) {
                DEGITX_LOG_ERROR(kLogNoise, "Buffer too small for message 0");
                return NoiseError::MESSAGE_TOO_LARGE;
            }
            DEGITX_LOG_DEBUG(kLogNoise, "Message 0: -> e");
            offset += write_e(message_out + offset);
        }
        else if (message_index_ == 2) {
            /* -> s, se */
            size_t s_len = NOISE_DH_SIZE + NOISE_TAG_SIZE;  /* encrypted static */
            if (max_len < s_len) {
                DEGITX_LOG_ERROR(kLogNoise, "Buffer too small for message 2");
                return NoiseError::MESSAGE_TOO_LARGE;
            }
            
            DEGITX_LOG_DEBUG(kLogNoise, "Message 2: -> s, se");
            offset += write_s(message_out + offset);
            
            /* se: DH(s, re) */
            if (!mix_dh(s_.private_key, re_.public_key)) {
                return NoiseError::INVALID_KEY;
            }
            
            handshake_complete_ = true;
            DEGITX_LOG_DEBUG(kLogNoise, "Handshake complete (initiator)");
        }
    } else {
        if (message_index_ == 1) {
            /* <- e, ee, s, es */
            size_t needed = NOISE_DH_SIZE + NOISE_DH_SIZE + NOISE_TAG_SIZE;
            if (max_len < needed) {
                DEGITX_LOG_ERROR(kLogNoise, "Buffer too small for message 1");
                return NoiseError::MESSAGE_TOO_LARGE;
            }
            
            DEGITX_LOG_DEBUG(kLogNoise, "Message 1: <- e, ee, s, es");
            
            /* e: send ephemeral */
            offset += write_e(message_out + offset);
            
            /* ee: DH(e, re) */
            if (!mix_dh(e_.private_key, re_.public_key)) {
                return NoiseError::INVALID_KEY;
            }
            
            /* s: send encrypted static */
            offset += write_s(message_out + offset);
            
            /* es: DH(e, rs) - but rs is not known yet for responder */
            /* Actually for XX, responder knows re from initiator's first message */
            /* es should be DH(local_static, remote_ephemeral) for responder */
            if (!mix_dh(s_.private_key, re_.public_key)) {
                return NoiseError::INVALID_KEY;
            }
        }
    }
    
    /* Append the payload. Per the Noise spec EncryptAndHash runs on every message,
     * even with an empty payload: once a key is established this still emits a
     * 16-byte auth tag and mixes it into the handshake hash (so the message length
     * and transcript match a spec-compliant peer). */
    {
        const uint8_t* pl  = (payload != nullptr) ? payload : reinterpret_cast<const uint8_t*>("");
        const size_t   pll = (payload != nullptr) ? payload_len : 0;
        const size_t   tag = symmetric_.cipher_.has_key() ? NOISE_TAG_SIZE : 0;
        if (offset + pll + tag > max_len) {
            DEGITX_LOG_ERROR(kLogNoise, "Buffer too small for payload");
            return NoiseError::MESSAGE_TOO_LARGE;
        }
        offset += symmetric_.encrypt_and_hash(pl, pll, message_out + offset);
        DEGITX_LOG_DEBUG(kLogNoise, "Encrypted payload: {} bytes", pll);
    }
    
    *message_out_len = offset;
    message_index_++;
    
    DEGITX_LOG_DEBUG(kLogNoise, "Handshake message written: {} bytes", offset);
    
    return NoiseError::OK;
}

NoiseError NoiseHandshakeState::read_message(
    const uint8_t* message, size_t message_len,
    uint8_t* payload_out, size_t* payload_out_len
) {
    if (!initialized_) {
        DEGITX_LOG_ERROR(kLogNoise, "read_message called on uninitialized handshake state");
        return NoiseError::INVALID_STATE;
    }
    
    if (handshake_complete_) {
        DEGITX_LOG_ERROR(kLogNoise, "read_message called but handshake already complete");
        return NoiseError::HANDSHAKE_ALREADY_COMPLETE;
    }
    
    DEGITX_LOG_DEBUG(kLogNoise, "Reading handshake message {} ({}): {} bytes", message_index_,
                     (is_initiator_ ? "initiator" : "responder"), message_len);

    /* On input, *payload_out_len carries the capacity of payload_out; capture it
     * before we overwrite it with the decrypted length below. */
    const size_t payload_cap = (payload_out_len != nullptr) ? *payload_out_len : 0;

    size_t offset = 0;
    size_t consumed;
    
    if (is_initiator_) {
        if (message_index_ == 1) {
            /* Receive: <- e, ee, s, es */
            DEGITX_LOG_DEBUG(kLogNoise, "Message 1: <- e, ee, s, es");
            
            /* e: read remote ephemeral */
            consumed = read_e(message + offset, message_len - offset);
            if (consumed == 0) {
                DEGITX_LOG_ERROR(kLogNoise, "Failed to read remote ephemeral in message 1");
                return NoiseError::DECRYPT_FAILED;
            }
            offset += consumed;
            
            /* ee: DH(e, re) */
            if (!mix_dh(e_.private_key, re_.public_key)) {
                return NoiseError::INVALID_KEY;
            }
            
            /* s: read encrypted remote static */
            consumed = read_s(message + offset, message_len - offset);
            if (consumed == 0) {
                DEGITX_LOG_ERROR(kLogNoise, "Failed to read remote static in message 1");
                return NoiseError::DECRYPT_FAILED;
            }
            offset += consumed;
            
            /* es: DH(e, rs) */
            if (!mix_dh(e_.private_key, rs_.public_key)) {
                return NoiseError::INVALID_KEY;
            }
        }
    } else {
        if (message_index_ == 0) {
            /* Receive: -> e */
            DEGITX_LOG_DEBUG(kLogNoise, "Message 0: -> e");
            consumed = read_e(message + offset, message_len - offset);
            if (consumed == 0) {
                DEGITX_LOG_ERROR(kLogNoise, "Failed to read remote ephemeral in message 0");
                return NoiseError::DECRYPT_FAILED;
            }
            offset += consumed;
        }
        else if (message_index_ == 2) {
            /* Receive: -> s, se */
            DEGITX_LOG_DEBUG(kLogNoise, "Message 2: -> s, se");
            
            /* s: read encrypted remote static */
            consumed = read_s(message + offset, message_len - offset);
            if (consumed == 0) {
                DEGITX_LOG_ERROR(kLogNoise, "Failed to read remote static in message 2");
                return NoiseError::DECRYPT_FAILED;
            }
            offset += consumed;
            
            /* se: DH(e, rs) */
            if (!mix_dh(e_.private_key, rs_.public_key)) {
                return NoiseError::INVALID_KEY;
            }
            
            handshake_complete_ = true;
            DEGITX_LOG_DEBUG(kLogNoise, "Handshake complete (responder)");
        }
    }
    
    /* Decrypt-and-hash the trailing payload. This runs on every message, even when
     * empty: DecryptAndHash mixes the (possibly empty) ciphertext into the handshake
     * hash, and once keyed it verifies the trailing auth tag. A successful decrypt
     * may legitimately yield 0 plaintext bytes, so only the sentinel means failure. */
    {
        const size_t remaining = message_len - offset;
        const size_t pt_len = symmetric_.decrypt_and_hash(message + offset, remaining, payload_out, payload_cap);
        if (pt_len == NOISE_DECRYPT_FAILED) {
            DEGITX_LOG_ERROR(kLogNoise, "Failed to decrypt payload in handshake message");
            return NoiseError::DECRYPT_FAILED;
        }
        *payload_out_len = pt_len;
        DEGITX_LOG_DEBUG(kLogNoise, "Decrypted payload: {} bytes", pt_len);
    }
    
    message_index_++;
    DEGITX_LOG_DEBUG(kLogNoise, "Handshake message processed successfully");
    
    return NoiseError::OK;
}

NoiseError NoiseHandshakeState::split(NoiseCipherState& send_cipher, NoiseCipherState& recv_cipher) {
    if (!handshake_complete_) {
        DEGITX_LOG_ERROR(kLogNoise, "split() called but handshake not complete");
        return NoiseError::HANDSHAKE_NOT_COMPLETE;
    }
    
    NoiseCipherState c1, c2;
    symmetric_.split(c1, c2);
    
    if (is_initiator_) {
        /* Initiator: c1 is for sending, c2 is for receiving */
        send_cipher = std::move(c1);
        recv_cipher = std::move(c2);
        DEGITX_LOG_DEBUG(kLogNoise, "HandshakeState split: initiator (c1=send, c2=recv)");
    } else {
        /* Responder: c2 is for sending, c1 is for receiving */
        send_cipher = std::move(c2);
        recv_cipher = std::move(c1);
        DEGITX_LOG_DEBUG(kLogNoise, "HandshakeState split: responder (c2=send, c1=recv)");
    }
    
    return NoiseError::OK;
}

void NoiseHandshakeState::clear() {
    symmetric_.clear();
    s_.clear();
    e_.clear();
    rs_.clear();
    re_.clear();
    is_initiator_ = false;
    message_index_ = 0;
    handshake_complete_ = false;
    initialized_ = false;
}

/* ========== NoiseSession Implementation ========== */

NoiseSession::NoiseSession() : transport_ready_(false) {}

NoiseSession::~NoiseSession() {
    clear();
}

NoiseError NoiseSession::start(bool is_initiator, const NoiseKeyPair* static_keypair,
                               const uint8_t* prologue, size_t prologue_len) {
    DEGITX_LOG_DEBUG(kLogNoise, "Session starting as {}",
                     (is_initiator ? "initiator" : "responder"));
    transport_ready_ = false;
    NoiseError err = handshake_.initialize(is_initiator, static_keypair, prologue, prologue_len);
    if (err != NoiseError::OK) {
        DEGITX_LOG_ERROR(kLogNoise, "Session start failed: {}", static_cast<int>(err));
    }
    return err;
}

NoiseError NoiseSession::handshake_step(
    const uint8_t* received_message, size_t received_len,
    uint8_t* send_message, size_t* send_len,
    bool* need_to_send
) {
    if (transport_ready_) {
        DEGITX_LOG_WARN(kLogNoise, "handshake_step called but transport already ready");
        return NoiseError::HANDSHAKE_ALREADY_COMPLETE;
    }
    
    DEGITX_LOG_DEBUG(kLogNoise, "Session handshake step (received: {} bytes)", received_len);
    
    NoiseError err;
    uint8_t payload_buf[256];
    size_t payload_len = sizeof(payload_buf);
    
    *need_to_send = false;
    
    /* If we received a message, process it */
    if (received_message != nullptr && received_len > 0) {
        err = handshake_.read_message(received_message, received_len, payload_buf, &payload_len);
        if (err != NoiseError::OK) {
            DEGITX_LOG_ERROR(kLogNoise, "Session handshake step: read_message failed with error {}",
                             static_cast<int>(err));
            return err;
        }
    }
    
    /* If handshake is not complete and it's our turn, write a message */
    if (!handshake_.is_handshake_complete()) {
        bool is_initiator = (handshake_.get_local_static_public() != nullptr);
        (void)is_initiator; // Used for documentation purposes
        
        /* Determine if it's our turn to send:
         * Initiator sends on message_index 0, 2
         * Responder sends on message_index 1
         */
        err = handshake_.write_message(nullptr, 0, send_message, send_len);
        if (err == NoiseError::OK) {
            *need_to_send = true;
            DEGITX_LOG_DEBUG(kLogNoise, "Session handshake step: message to send ({} bytes)",
                             *send_len);
        }
    }
    
    /* Check if handshake completed */
    if (handshake_.is_handshake_complete()) {
        /* XX authenticates both ends: a completed handshake must carry the peer's
         * static key. If it does not, the peer sent empty frames that skipped
         * read_message, and splitting here would establish an unauthenticated
         * session (remote static all-zero). Refuse it. */
        if (!handshake_.has_remote_static()) {
            DEGITX_LOG_ERROR(kLogNoise, "Session handshake step: completed without remote static "
                             "key");
            return NoiseError::INVALID_STATE;
        }
        err = handshake_.split(send_cipher_, recv_cipher_);
        if (err != NoiseError::OK) {
            DEGITX_LOG_ERROR(kLogNoise, "Session handshake step: split failed with error {}",
                             static_cast<int>(err));
            return err;
        }
        transport_ready_ = true;
        DEGITX_LOG_DEBUG(kLogNoise, "Session transport ready - handshake complete");
    }
    
    return NoiseError::OK;
}

bool NoiseSession::is_handshake_complete() const {
    return transport_ready_;
}

size_t NoiseSession::encrypt(const uint8_t* plaintext, size_t pt_len, uint8_t* ciphertext) {
    if (!transport_ready_) {
        DEGITX_LOG_ERROR(kLogNoise, "Session encrypt called but transport not ready");
        return 0;
    }
    
    size_t result = send_cipher_.encrypt_with_ad(nullptr, 0, plaintext, pt_len, ciphertext);
    if (result > 0) {
        DEGITX_LOG_DEBUG(kLogNoise, "Session encrypted {} bytes -> {} bytes", pt_len, result);
    }
    return result;
}

size_t NoiseSession::decrypt(const uint8_t* ciphertext, size_t ct_len, uint8_t* plaintext) {
    if (!transport_ready_) {
        DEGITX_LOG_ERROR(kLogNoise, "Session decrypt called but transport not ready");
        return 0;
    }
    
    size_t result = recv_cipher_.decrypt_with_ad(nullptr, 0, ciphertext, ct_len, plaintext);
    if (result != NOISE_DECRYPT_FAILED) {
        DEGITX_LOG_DEBUG(kLogNoise, "Session decrypted {} bytes -> {} bytes", ct_len, result);
    } else {
        DEGITX_LOG_ERROR(kLogNoise, "Session decrypt failed for {} bytes", ct_len);
    }
    return result;
}

NoiseError NoiseSession::take_transport(NoiseCipherState& send, NoiseCipherState& recv) {
    if (!transport_ready_) return NoiseError::HANDSHAKE_NOT_COMPLETE;
    send.take(send_cipher_);
    recv.take(recv_cipher_);
    transport_ready_ = false;
    return NoiseError::OK;
}

const uint8_t* NoiseSession::get_remote_static_public() const {
    return handshake_.get_remote_static_public();
}

std::vector<uint8_t> NoiseSession::get_handshake_hash() const {
    const uint8_t* hash = handshake_.get_handshake_hash();
    return std::vector<uint8_t>(hash, hash + NOISE_HASH_SIZE);
}

void NoiseSession::clear() {
    handshake_.clear();
    send_cipher_.clear();
    recv_cipher_.clear();
    transport_ready_ = false;
}

/* ========== Utility Functions ========== */

void noise_generate_keypair(NoiseKeyPair& keypair) {
    /* Any 32 bytes are an X25519 private key: X25519 clamps them itself. */
    generate_random_bytes(keypair.private_key, NOISE_DH_SIZE);
    const auto public_key = degitx::crypto::X25519::public_key(key_bytes(keypair.private_key));
    memcpy(keypair.public_key, public_key.data(), NOISE_DH_SIZE);
    keypair.has_keys = true;
    
    DEGITX_LOG_DEBUG(kLogNoise, "Generated static keypair (pub: {}...)",
                     format_key_prefix(keypair.public_key));
}

void noise_derive_public_key(const uint8_t private_key[NOISE_DH_SIZE], 
                             uint8_t public_key[NOISE_DH_SIZE]) {
    const auto derived = degitx::crypto::X25519::public_key(key_bytes(private_key));
    memcpy(public_key, derived.data(), NOISE_DH_SIZE);

    DEGITX_LOG_DEBUG(kLogNoise, "Derived public key from private key (pub: {}...)",
                     format_key_prefix(public_key));
}

} /* namespace librats */
