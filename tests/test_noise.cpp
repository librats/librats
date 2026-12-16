/**
 * @file test_noise.cpp
 * @brief Unit tests for Noise Protocol implementation
 */

#include <gtest/gtest.h>
#include <cstring>
#include <string>
#include <vector>
#include "librats/crypto/noise.h"

extern "C" {
#include "librats/crypto/chachapoly.h"
}

using namespace librats;

// =============================================================================
// ChaCha20-Poly1305 AEAD Tests
// =============================================================================

class ChaChaPolyTest : public ::testing::Test {
protected:
    void SetUp() override {}
    void TearDown() override {}
};

TEST_F(ChaChaPolyTest, EncryptDecrypt) {
    uint8_t key[32];
    uint8_t nonce[12];
    
    for (int i = 0; i < 32; i++) key[i] = static_cast<uint8_t>(i);
    for (int i = 0; i < 12; i++) nonce[i] = static_cast<uint8_t>(i + 100);
    
    const char* plaintext = "Hello, Noise Protocol!";
    size_t pt_len = strlen(plaintext);
    
    std::vector<uint8_t> ciphertext(pt_len + RATS_CHACHAPOLY_TAG_SIZE);
    std::vector<uint8_t> decrypted(pt_len);
    
    // Encrypt
    size_t ct_len = rats_chachapoly_encrypt(
        key, nonce,
        nullptr, 0,
        reinterpret_cast<const uint8_t*>(plaintext), pt_len,
        ciphertext.data()
    );
    
    EXPECT_EQ(ct_len, pt_len + RATS_CHACHAPOLY_TAG_SIZE);
    
    // Decrypt
    size_t dec_len = rats_chachapoly_decrypt(
        key, nonce,
        nullptr, 0,
        ciphertext.data(), ct_len,
        decrypted.data()
    );
    
    EXPECT_EQ(dec_len, pt_len);
    EXPECT_EQ(memcmp(plaintext, decrypted.data(), pt_len), 0);
}

TEST_F(ChaChaPolyTest, EncryptDecryptWithAD) {
    uint8_t key[32];
    uint8_t nonce[12];
    
    for (int i = 0; i < 32; i++) key[i] = static_cast<uint8_t>(i * 3);
    for (int i = 0; i < 12; i++) nonce[i] = static_cast<uint8_t>(i + 50);
    
    const char* plaintext = "Secret message";
    const char* ad = "Associated data";
    size_t pt_len = strlen(plaintext);
    size_t ad_len = strlen(ad);
    
    std::vector<uint8_t> ciphertext(pt_len + RATS_CHACHAPOLY_TAG_SIZE);
    std::vector<uint8_t> decrypted(pt_len);
    
    // Encrypt
    size_t ct_len = rats_chachapoly_encrypt(
        key, nonce,
        reinterpret_cast<const uint8_t*>(ad), ad_len,
        reinterpret_cast<const uint8_t*>(plaintext), pt_len,
        ciphertext.data()
    );
    
    EXPECT_EQ(ct_len, pt_len + RATS_CHACHAPOLY_TAG_SIZE);
    
    // Decrypt with correct AD
    size_t dec_len = rats_chachapoly_decrypt(
        key, nonce,
        reinterpret_cast<const uint8_t*>(ad), ad_len,
        ciphertext.data(), ct_len,
        decrypted.data()
    );
    
    EXPECT_EQ(dec_len, pt_len);
    EXPECT_EQ(memcmp(plaintext, decrypted.data(), pt_len), 0);
}

TEST_F(ChaChaPolyTest, DecryptWithWrongADFails) {
    uint8_t key[32];
    uint8_t nonce[12];
    
    for (int i = 0; i < 32; i++) key[i] = static_cast<uint8_t>(i * 3);
    for (int i = 0; i < 12; i++) nonce[i] = static_cast<uint8_t>(i + 50);
    
    const char* plaintext = "Secret message";
    const char* ad = "Associated data";
    const char* wrong_ad = "Wrong associated data";
    size_t pt_len = strlen(plaintext);
    size_t ad_len = strlen(ad);
    
    std::vector<uint8_t> ciphertext(pt_len + RATS_CHACHAPOLY_TAG_SIZE);
    std::vector<uint8_t> decrypted(pt_len);
    
    // Encrypt
    rats_chachapoly_encrypt(
        key, nonce,
        reinterpret_cast<const uint8_t*>(ad), ad_len,
        reinterpret_cast<const uint8_t*>(plaintext), pt_len,
        ciphertext.data()
    );
    
    // Decrypt with wrong AD should fail
    size_t dec_len = rats_chachapoly_decrypt(
        key, nonce,
        reinterpret_cast<const uint8_t*>(wrong_ad), strlen(wrong_ad),
        ciphertext.data(), pt_len + RATS_CHACHAPOLY_TAG_SIZE,
        decrypted.data()
    );

    EXPECT_EQ(dec_len, RATS_CHACHAPOLY_DECRYPT_FAILED);
}

TEST_F(ChaChaPolyTest, TamperedCiphertextFails) {
    uint8_t key[32];
    uint8_t nonce[12];
    
    for (int i = 0; i < 32; i++) key[i] = static_cast<uint8_t>(i);
    for (int i = 0; i < 12; i++) nonce[i] = static_cast<uint8_t>(i + 100);
    
    const char* plaintext = "Hello, Noise!";
    size_t pt_len = strlen(plaintext);
    
    std::vector<uint8_t> ciphertext(pt_len + RATS_CHACHAPOLY_TAG_SIZE);
    std::vector<uint8_t> decrypted(pt_len);
    
    // Encrypt
    size_t ct_len = rats_chachapoly_encrypt(
        key, nonce,
        nullptr, 0,
        reinterpret_cast<const uint8_t*>(plaintext), pt_len,
        ciphertext.data()
    );
    
    // Tamper with ciphertext
    ciphertext[0] ^= 0x01;
    
    // Decrypt should fail
    size_t dec_len = rats_chachapoly_decrypt(
        key, nonce,
        nullptr, 0,
        ciphertext.data(), ct_len,
        decrypted.data()
    );

    EXPECT_EQ(dec_len, RATS_CHACHAPOLY_DECRYPT_FAILED);
}

// =============================================================================
// SymmetricState known answers
// =============================================================================

// The expected values come from the Noise spec's own definitions (revision 34, sections 4.3
// and 5.2: HASH is SHA-256, HKDF two outputs of HMAC-SHA256) computed independently with
// Python's hashlib and hmac, so they pin the chaining key and handshake hash a peer running any other implementation
// derives. A change here breaks the handshake with every deployed node.
namespace {

std::string hex(const uint8_t* data, size_t len) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < len; ++i) {
        out += digits[data[i] >> 4];
        out += digits[data[i] & 0x0f];
    }
    return out;
}

struct SymmetricAnswers {
    std::string hash;
    std::string first;
    std::string second;
};

SymmetricAnswers run_symmetric(const char* protocol_name) {
    NoiseSymmetricState state;
    state.initialize_symmetric(protocol_name);
    const std::string prologue = "librats prologue";
    state.mix_hash(reinterpret_cast<const uint8_t*>(prologue.data()), prologue.size());
    uint8_t ikm[32];
    for (size_t i = 0; i < sizeof(ikm); ++i) ikm[i] = static_cast<uint8_t>(i);
    state.mix_key(ikm, sizeof(ikm));
    const std::string payload = "payload";
    state.mix_hash(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());

    NoiseCipherState c1;
    NoiseCipherState c2;
    state.split(c1, c2);
    uint8_t k1[NOISE_KEY_SIZE];
    uint8_t k2[NOISE_KEY_SIZE];
    c1.derive("label", k1);
    c2.derive("label", k2);
    return {hex(state.get_handshake_hash(), NOISE_HASH_SIZE), hex(k1, sizeof(k1)), hex(k2, sizeof(k2))};
}

} // namespace

TEST(NoiseKnownAnswerTest, SymmetricStateMatchesTheSpecWithAPaddedName) {
    const SymmetricAnswers a = run_symmetric("Noise_XX_25519_ChaChaPoly_SHA256");  // 32 bytes
    EXPECT_EQ(a.hash, "a00b61332bac53ccac00f72e07175b0d40812300d7ff3526eb4027c03a1e7240");
    EXPECT_EQ(a.first, "0c37776f1e6977af3ff042440cb802f9dc4eee38d992fa8cf002c5a8719c9e50");
    EXPECT_EQ(a.second, "b1f53e1948120084275aa59821c2afa45fb599c36465d3ad01b32186b9a57d4e");
}

TEST(NoiseKnownAnswerTest, SymmetricStateMatchesTheSpecWithAHashedName) {
    const SymmetricAnswers a = run_symmetric("Noise_XX_25519_ChaChaPoly_SHA256 with a longer name");
    EXPECT_EQ(a.hash, "cd97ef14e403d2365d009d74be00bf68a8cec6bca9e936569e3de8eb58f28a7d");
    EXPECT_EQ(a.first, "060578bef304ec5e10b5cf1bc1f033c47315e542e8ae70c0d87ee24ab850140d");
    EXPECT_EQ(a.second, "693085f9e91506c60548a311b9bc980ac59e8ea7303b52c617d5de9d2c7b80e3");
}

// =============================================================================
// NoiseCipherState Tests
// =============================================================================

class NoiseCipherStateTest : public ::testing::Test {
protected:
    void SetUp() override {}
    void TearDown() override {}
};

TEST_F(NoiseCipherStateTest, EncryptDecrypt) {
    uint8_t key[32];
    for (int i = 0; i < 32; i++) key[i] = static_cast<uint8_t>(i);
    
    NoiseCipherState cipher1;
    NoiseCipherState cipher2;
    
    cipher1.initialize_key(key);
    cipher2.initialize_key(key);
    
    const char* message = "Hello, Noise CipherState!";
    size_t msg_len = strlen(message);
    
    std::vector<uint8_t> ciphertext(msg_len + NOISE_TAG_SIZE);
    std::vector<uint8_t> decrypted(msg_len);
    
    // Encrypt
    size_t ct_len = cipher1.encrypt_with_ad(
        nullptr, 0,
        reinterpret_cast<const uint8_t*>(message), msg_len,
        ciphertext.data()
    );
    
    EXPECT_EQ(ct_len, msg_len + NOISE_TAG_SIZE);
    
    // Decrypt
    size_t pt_len = cipher2.decrypt_with_ad(
        nullptr, 0,
        ciphertext.data(), ct_len,
        decrypted.data()
    );
    
    EXPECT_EQ(pt_len, msg_len);
    EXPECT_EQ(memcmp(message, decrypted.data(), msg_len), 0);
}

TEST_F(NoiseCipherStateTest, NonceIncrement) {
    uint8_t key[32];
    for (int i = 0; i < 32; i++) key[i] = static_cast<uint8_t>(i);
    
    NoiseCipherState cipher;
    cipher.initialize_key(key);
    
    EXPECT_EQ(cipher.get_nonce(), 0u);
    
    uint8_t pt[16] = {0};
    uint8_t ct[32];
    
    cipher.encrypt_with_ad(nullptr, 0, pt, 16, ct);
    EXPECT_EQ(cipher.get_nonce(), 1u);
    
    cipher.encrypt_with_ad(nullptr, 0, pt, 16, ct);
    EXPECT_EQ(cipher.get_nonce(), 2u);
}

TEST_F(NoiseCipherStateTest, NoKeyPassthrough) {
    NoiseCipherState cipher;
    
    EXPECT_FALSE(cipher.has_key());
    
    const char* message = "No encryption";
    size_t msg_len = strlen(message);
    
    std::vector<uint8_t> output(msg_len);
    
    // Without key, should just copy data
    size_t out_len = cipher.encrypt_with_ad(
        nullptr, 0,
        reinterpret_cast<const uint8_t*>(message), msg_len,
        output.data()
    );
    
    EXPECT_EQ(out_len, msg_len);
    EXPECT_EQ(memcmp(message, output.data(), msg_len), 0);
}

// =============================================================================
// NoiseSymmetricState Tests
// =============================================================================

class NoiseSymmetricStateTest : public ::testing::Test {
protected:
    void SetUp() override {}
    void TearDown() override {}
};

TEST_F(NoiseSymmetricStateTest, InitializeSymmetric) {
    NoiseSymmetricState ss;
    ss.initialize_symmetric(NOISE_PROTOCOL_NAME);
    
    // Hash should be non-zero after initialization
    const uint8_t* h = ss.get_handshake_hash();
    bool all_zero = true;
    for (int i = 0; i < 32; i++) {
        if (h[i] != 0) {
            all_zero = false;
            break;
        }
    }
    EXPECT_FALSE(all_zero);
}

TEST_F(NoiseSymmetricStateTest, MixHash) {
    NoiseSymmetricState ss;
    ss.initialize_symmetric(NOISE_PROTOCOL_NAME);
    
    uint8_t h1[32];
    memcpy(h1, ss.get_handshake_hash(), 32);
    
    const char* data = "Some data to mix";
    ss.mix_hash(reinterpret_cast<const uint8_t*>(data), strlen(data));
    
    // Hash should change after mixing
    EXPECT_NE(memcmp(h1, ss.get_handshake_hash(), 32), 0);
}

TEST_F(NoiseSymmetricStateTest, Split) {
    NoiseSymmetricState ss;
    ss.initialize_symmetric(NOISE_PROTOCOL_NAME);
    
    // Mix in some key material
    uint8_t key[32];
    for (int i = 0; i < 32; i++) key[i] = static_cast<uint8_t>(i);
    ss.mix_key(key, 32);
    
    NoiseCipherState c1, c2;
    ss.split(c1, c2);
    
    EXPECT_TRUE(c1.has_key());
    EXPECT_TRUE(c2.has_key());
}

// =============================================================================
// NoiseHandshakeState Tests
// =============================================================================

class NoiseHandshakeStateTest : public ::testing::Test {
protected:
    void SetUp() override {}
    void TearDown() override {}
};

TEST_F(NoiseHandshakeStateTest, Initialize) {
    NoiseHandshakeState hs;
    NoiseError err = hs.initialize(true); // initiator
    
    EXPECT_EQ(err, NoiseError::OK);
    EXPECT_FALSE(hs.is_handshake_complete());
}

TEST_F(NoiseHandshakeStateTest, XXPatternFullHandshake) {
    // Create initiator and responder
    NoiseHandshakeState initiator;
    NoiseHandshakeState responder;
    
    NoiseError err = initiator.initialize(true);
    EXPECT_EQ(err, NoiseError::OK);
    
    err = responder.initialize(false);
    EXPECT_EQ(err, NoiseError::OK);
    
    uint8_t message[256];
    uint8_t payload[256];
    size_t msg_len, payload_len;
    
    // Message 0: Initiator -> Responder (e)
    msg_len = sizeof(message);
    err = initiator.write_message(nullptr, 0, message, &msg_len);
    EXPECT_EQ(err, NoiseError::OK);
    EXPECT_GT(msg_len, 0u);
    
    payload_len = sizeof(payload);
    err = responder.read_message(message, msg_len, payload, &payload_len);
    EXPECT_EQ(err, NoiseError::OK);
    
    // Message 1: Responder -> Initiator (e, ee, s, es)
    msg_len = sizeof(message);
    err = responder.write_message(nullptr, 0, message, &msg_len);
    EXPECT_EQ(err, NoiseError::OK);
    EXPECT_GT(msg_len, 0u);
    
    payload_len = sizeof(payload);
    err = initiator.read_message(message, msg_len, payload, &payload_len);
    EXPECT_EQ(err, NoiseError::OK);
    
    // Message 2: Initiator -> Responder (s, se)
    msg_len = sizeof(message);
    err = initiator.write_message(nullptr, 0, message, &msg_len);
    EXPECT_EQ(err, NoiseError::OK);
    EXPECT_GT(msg_len, 0u);
    
    // Initiator should be done after sending message 2
    EXPECT_TRUE(initiator.is_handshake_complete());
    
    payload_len = sizeof(payload);
    err = responder.read_message(message, msg_len, payload, &payload_len);
    EXPECT_EQ(err, NoiseError::OK);
    
    // Responder should be done after receiving message 2
    EXPECT_TRUE(responder.is_handshake_complete());
    
    // Both should have each other's static keys
    EXPECT_TRUE(initiator.has_remote_static());
    EXPECT_TRUE(responder.has_remote_static());
    
    // Check that keys match
    EXPECT_EQ(memcmp(
        initiator.get_remote_static_public(),
        responder.get_local_static_public(),
        32
    ), 0);
    
    EXPECT_EQ(memcmp(
        responder.get_remote_static_public(),
        initiator.get_local_static_public(),
        32
    ), 0);
}

TEST_F(NoiseHandshakeStateTest, SpecMessageSizesWithEmptyPayloads) {
    // Noise_XX with empty payloads must produce spec-exact message sizes. Once a key
    // is established, EncryptAndHash over an *empty* payload still emits a 16-byte auth
    // tag and mixes it into the transcript, so:
    //   msg0  -> e               : 32                (ephemeral; cipher unkeyed -> no tag)
    //   msg1  <- e, ee, s, es    : 32 + (32+16) + 16 = 96
    //   msg2  -> s, se           :      (32+16) + 16 = 64
    // Omitting those trailing tags (the earlier behavior) diverged from the spec and
    // broke interop with any compliant Noise implementation.
    NoiseHandshakeState initiator, responder;
    ASSERT_EQ(initiator.initialize(true), NoiseError::OK);
    ASSERT_EQ(responder.initialize(false), NoiseError::OK);

    uint8_t message[256], payload[256];
    size_t msg_len, payload_len;

    // msg0: -> e
    msg_len = sizeof(message);
    ASSERT_EQ(initiator.write_message(nullptr, 0, message, &msg_len), NoiseError::OK);
    EXPECT_EQ(msg_len, NOISE_DH_SIZE);  // 32
    payload_len = sizeof(payload);
    ASSERT_EQ(responder.read_message(message, msg_len, payload, &payload_len), NoiseError::OK);
    EXPECT_EQ(payload_len, 0u);

    // msg1: <- e, ee, s, es
    msg_len = sizeof(message);
    ASSERT_EQ(responder.write_message(nullptr, 0, message, &msg_len), NoiseError::OK);
    EXPECT_EQ(msg_len, NOISE_DH_SIZE + (NOISE_DH_SIZE + NOISE_TAG_SIZE) + NOISE_TAG_SIZE);  // 96
    payload_len = sizeof(payload);
    ASSERT_EQ(initiator.read_message(message, msg_len, payload, &payload_len), NoiseError::OK);
    EXPECT_EQ(payload_len, 0u);

    // msg2: -> s, se
    msg_len = sizeof(message);
    ASSERT_EQ(initiator.write_message(nullptr, 0, message, &msg_len), NoiseError::OK);
    EXPECT_EQ(msg_len, (NOISE_DH_SIZE + NOISE_TAG_SIZE) + NOISE_TAG_SIZE);  // 64
    ASSERT_TRUE(initiator.is_handshake_complete());
    payload_len = sizeof(payload);
    ASSERT_EQ(responder.read_message(message, msg_len, payload, &payload_len), NoiseError::OK);
    EXPECT_EQ(payload_len, 0u);
    ASSERT_TRUE(responder.is_handshake_complete());

    // Both sides must derive the identical transcript hash.
    EXPECT_EQ(memcmp(initiator.get_handshake_hash(),
                     responder.get_handshake_hash(), NOISE_HASH_SIZE), 0);
}

TEST_F(NoiseHandshakeStateTest, NonEmptyHandshakePayloadRoundTrips) {
    // A non-empty payload carried in the final XX message must decrypt intact, and
    // the empty-payload path (earlier messages) must not disturb it.
    NoiseHandshakeState initiator, responder;
    ASSERT_EQ(initiator.initialize(true), NoiseError::OK);
    ASSERT_EQ(responder.initialize(false), NoiseError::OK);

    uint8_t message[256], payload[256];
    size_t msg_len, payload_len;

    msg_len = sizeof(message);
    ASSERT_EQ(initiator.write_message(nullptr, 0, message, &msg_len), NoiseError::OK);
    payload_len = sizeof(payload);
    ASSERT_EQ(responder.read_message(message, msg_len, payload, &payload_len), NoiseError::OK);

    msg_len = sizeof(message);
    ASSERT_EQ(responder.write_message(nullptr, 0, message, &msg_len), NoiseError::OK);
    payload_len = sizeof(payload);
    ASSERT_EQ(initiator.read_message(message, msg_len, payload, &payload_len), NoiseError::OK);

    // msg2 carries a real payload.
    const char* secret = "payload-in-final-handshake-message";
    const size_t secret_len = strlen(secret);
    msg_len = sizeof(message);
    ASSERT_EQ(initiator.write_message(reinterpret_cast<const uint8_t*>(secret), secret_len, message, &msg_len),
              NoiseError::OK);
    payload_len = sizeof(payload);
    ASSERT_EQ(responder.read_message(message, msg_len, payload, &payload_len), NoiseError::OK);
    ASSERT_EQ(payload_len, secret_len);
    EXPECT_EQ(memcmp(payload, secret, secret_len), 0);
}

TEST_F(NoiseHandshakeStateTest, SplitAndTransport) {
    // Complete handshake
    NoiseHandshakeState initiator;
    NoiseHandshakeState responder;
    
    initiator.initialize(true);
    responder.initialize(false);
    
    uint8_t message[256];
    uint8_t payload[256];
    size_t msg_len, payload_len;
    
    // Message 0
    msg_len = sizeof(message);
    initiator.write_message(nullptr, 0, message, &msg_len);
    payload_len = sizeof(payload);
    responder.read_message(message, msg_len, payload, &payload_len);
    
    // Message 1
    msg_len = sizeof(message);
    responder.write_message(nullptr, 0, message, &msg_len);
    payload_len = sizeof(payload);
    initiator.read_message(message, msg_len, payload, &payload_len);
    
    // Message 2
    msg_len = sizeof(message);
    initiator.write_message(nullptr, 0, message, &msg_len);
    payload_len = sizeof(payload);
    responder.read_message(message, msg_len, payload, &payload_len);
    
    // Split into transport ciphers
    NoiseCipherState initiator_send, initiator_recv;
    NoiseCipherState responder_send, responder_recv;
    
    NoiseError err = initiator.split(initiator_send, initiator_recv);
    EXPECT_EQ(err, NoiseError::OK);
    
    err = responder.split(responder_send, responder_recv);
    EXPECT_EQ(err, NoiseError::OK);
    
    // Test transport encryption
    const char* test_message = "Hello from initiator!";
    size_t test_len = strlen(test_message);
    
    std::vector<uint8_t> ciphertext(test_len + NOISE_TAG_SIZE);
    std::vector<uint8_t> decrypted(test_len);
    
    // Initiator sends, responder receives
    size_t ct_len = initiator_send.encrypt_with_ad(
        nullptr, 0,
        reinterpret_cast<const uint8_t*>(test_message), test_len,
        ciphertext.data()
    );
    
    size_t pt_len = responder_recv.decrypt_with_ad(
        nullptr, 0,
        ciphertext.data(), ct_len,
        decrypted.data()
    );
    
    EXPECT_EQ(pt_len, test_len);
    EXPECT_EQ(memcmp(test_message, decrypted.data(), test_len), 0);
    
    // Responder sends, initiator receives
    const char* reply = "Hello from responder!";
    size_t reply_len = strlen(reply);
    
    ciphertext.resize(reply_len + NOISE_TAG_SIZE);
    decrypted.resize(reply_len);
    
    ct_len = responder_send.encrypt_with_ad(
        nullptr, 0,
        reinterpret_cast<const uint8_t*>(reply), reply_len,
        ciphertext.data()
    );
    
    pt_len = initiator_recv.decrypt_with_ad(
        nullptr, 0,
        ciphertext.data(), ct_len,
        decrypted.data()
    );
    
    EXPECT_EQ(pt_len, reply_len);
    EXPECT_EQ(memcmp(reply, decrypted.data(), reply_len), 0);
}

TEST_F(NoiseHandshakeStateTest, HandshakeWithPrologue) {
    NoiseHandshakeState initiator;
    NoiseHandshakeState responder;
    
    const char* prologue = "librats/1.0";
    
    NoiseError err = initiator.initialize(true, nullptr, 
                                           reinterpret_cast<const uint8_t*>(prologue), strlen(prologue));
    EXPECT_EQ(err, NoiseError::OK);
    
    err = responder.initialize(false, nullptr,
                               reinterpret_cast<const uint8_t*>(prologue), strlen(prologue));
    EXPECT_EQ(err, NoiseError::OK);
    
    // Complete handshake
    uint8_t message[256];
    uint8_t payload[256];
    size_t msg_len, payload_len;
    
    msg_len = sizeof(message);
    initiator.write_message(nullptr, 0, message, &msg_len);
    payload_len = sizeof(payload);
    responder.read_message(message, msg_len, payload, &payload_len);
    
    msg_len = sizeof(message);
    responder.write_message(nullptr, 0, message, &msg_len);
    payload_len = sizeof(payload);
    initiator.read_message(message, msg_len, payload, &payload_len);
    
    msg_len = sizeof(message);
    initiator.write_message(nullptr, 0, message, &msg_len);
    payload_len = sizeof(payload);
    responder.read_message(message, msg_len, payload, &payload_len);
    
    EXPECT_TRUE(initiator.is_handshake_complete());
    EXPECT_TRUE(responder.is_handshake_complete());
}

// =============================================================================
// NoiseSession Tests
// =============================================================================

class NoiseSessionTest : public ::testing::Test {
protected:
    void SetUp() override {}
    void TearDown() override {}
};

TEST_F(NoiseSessionTest, FullSession) {
    NoiseSession initiator;
    NoiseSession responder;
    
    NoiseError err = initiator.start(true);
    EXPECT_EQ(err, NoiseError::OK);
    
    err = responder.start(false);
    EXPECT_EQ(err, NoiseError::OK);
    
    EXPECT_FALSE(initiator.is_handshake_complete());
    EXPECT_FALSE(responder.is_handshake_complete());
}

// A peer that sends empty handshake frames presents no static key. The initiator
// must not treat the handshake as complete: read_message is skipped for an empty
// frame, so the remote static key is never set, yet write_message still advances
// the handshake. Driving two empty frames must not reach transport-ready with an
// all-zero remote static key (that would be an unauthenticated session an active
// MITM could establish and read).
TEST_F(NoiseSessionTest, EmptyFramesDoNotCompleteInitiatorHandshake) {
    NoiseKeyPair initiator_static;
    noise_generate_keypair(initiator_static);

    NoiseSession initiator;
    EXPECT_EQ(initiator.start(true, &initiator_static), NoiseError::OK);

    uint8_t message[1024];
    size_t message_len = sizeof(message);
    bool need_to_send = false;

    // Legitimate first message (-> e).
    EXPECT_EQ(initiator.handshake_step(nullptr, 0, message, &message_len, &need_to_send),
              NoiseError::OK);
    EXPECT_FALSE(initiator.is_handshake_complete());

    // The peer answers with two empty frames instead of (e, ee, s, es).
    for (int i = 0; i < 2; i++) {
        message_len = sizeof(message);
        need_to_send = false;
        initiator.handshake_step(nullptr, 0, message, &message_len, &need_to_send);
    }

    EXPECT_FALSE(initiator.is_handshake_complete());

    // If the handshake ever does complete, it must be against a real remote key,
    // never the all-zero default of an unauthenticated peer.
    if (initiator.is_handshake_complete()) {
        const uint8_t* remote_static = initiator.get_remote_static_public();
        bool all_zero = true;
        for (size_t i = 0; i < NOISE_DH_SIZE; i++) {
            if (remote_static[i] != 0) {
                all_zero = false;
                break;
            }
        }
        EXPECT_FALSE(all_zero);
    }
}

// =============================================================================
// Utility Function Tests
// =============================================================================

class NoiseUtilTest : public ::testing::Test {
protected:
    void SetUp() override {}
    void TearDown() override {}
};

TEST_F(NoiseUtilTest, GenerateKeypair) {
    NoiseKeyPair kp1, kp2;
    
    noise_generate_keypair(kp1);
    noise_generate_keypair(kp2);
    
    EXPECT_TRUE(kp1.has_keys);
    EXPECT_TRUE(kp2.has_keys);
    
    // Private keys should be different
    EXPECT_NE(memcmp(kp1.private_key, kp2.private_key, 32), 0);
    
    // Public keys should be different
    EXPECT_NE(memcmp(kp1.public_key, kp2.public_key, 32), 0);
}

TEST_F(NoiseUtilTest, DerivePublicKey) {
    NoiseKeyPair kp;
    noise_generate_keypair(kp);
    
    uint8_t derived_public[32];
    noise_derive_public_key(kp.private_key, derived_public);
    
    EXPECT_EQ(memcmp(kp.public_key, derived_public, 32), 0);
}

TEST_F(NoiseUtilTest, KeypairClear) {
    NoiseKeyPair kp;
    noise_generate_keypair(kp);
    
    EXPECT_TRUE(kp.has_keys);
    
    kp.clear();
    
    EXPECT_FALSE(kp.has_keys);
    
    // Private key should be zeroed
    bool all_zero = true;
    for (int i = 0; i < 32; i++) {
        if (kp.private_key[i] != 0) {
            all_zero = false;
            break;
        }
    }
    EXPECT_TRUE(all_zero);
}
