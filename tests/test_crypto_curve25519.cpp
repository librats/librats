/**
 * @file test_crypto_curve25519.cpp
 * @brief Unit tests for Curve25519 Diffie-Hellman implementation
 */

#include <gtest/gtest.h>
#include <cstring>
#include "librats/crypto/curve25519.h"

class Curve25519Test : public ::testing::Test {
protected:
    void SetUp() override {}
    void TearDown() override {}
};

// Test vector from RFC 7748
TEST_F(Curve25519Test, RFC7748TestVector1) {
    // Alice's private key (clamped)
    uint8_t alice_private[32] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
        0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
        0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
    };
    
    // Expected Alice's public key
    uint8_t alice_public_expected[32] = {
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
        0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
        0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
        0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a
    };
    
    uint8_t alice_public[32];
    
    // Derive public key from private key
    rats_curve25519_donna(alice_public, alice_private, rats_curve25519_basepoint);
    
    EXPECT_EQ(memcmp(alice_public, alice_public_expected, 32), 0);
}

TEST_F(Curve25519Test, RFC7748TestVector2) {
    // Bob's private key (clamped)
    uint8_t bob_private[32] = {
        0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b,
        0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
        0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd,
        0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb
    };
    
    // Expected Bob's public key
    uint8_t bob_public_expected[32] = {
        0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4,
        0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
        0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d,
        0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f
    };
    
    uint8_t bob_public[32];
    
    // Derive public key from private key
    rats_curve25519_donna(bob_public, bob_private, rats_curve25519_basepoint);
    
    EXPECT_EQ(memcmp(bob_public, bob_public_expected, 32), 0);
}

TEST_F(Curve25519Test, SharedSecretAgreement) {
    // Alice's private key
    uint8_t alice_private[32] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
        0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
        0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
    };
    
    // Bob's private key
    uint8_t bob_private[32] = {
        0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b,
        0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
        0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd,
        0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb
    };
    
    // Expected shared secret from RFC 7748
    uint8_t shared_expected[32] = {
        0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1,
        0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
        0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33,
        0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42
    };
    
    uint8_t alice_public[32], bob_public[32];
    uint8_t shared_alice[32], shared_bob[32];
    
    // Generate public keys
    rats_curve25519_donna(alice_public, alice_private, rats_curve25519_basepoint);
    rats_curve25519_donna(bob_public, bob_private, rats_curve25519_basepoint);
    
    // Compute shared secrets
    rats_curve25519_donna(shared_alice, alice_private, bob_public);
    rats_curve25519_donna(shared_bob, bob_private, alice_public);
    
    // Both should derive the same shared secret
    EXPECT_EQ(memcmp(shared_alice, shared_bob, 32), 0);
    
    // And it should match the expected value
    EXPECT_EQ(memcmp(shared_alice, shared_expected, 32), 0);
}

TEST_F(Curve25519Test, BasepointIsCorrect) {
    // The basepoint should be 9 (little-endian)
    uint8_t expected_basepoint[32] = {9};
    memset(expected_basepoint + 1, 0, 31);
    
    EXPECT_EQ(memcmp(rats_curve25519_basepoint, expected_basepoint, 32), 0);
}

TEST_F(Curve25519Test, DeterministicOutput) {
    uint8_t private_key[32];
    uint8_t public1[32], public2[32];
    
    // Create a test private key
    for (int i = 0; i < 32; i++) {
        private_key[i] = static_cast<uint8_t>(i + 1);
    }
    
    // Generate public key twice
    rats_curve25519_donna(public1, private_key, rats_curve25519_basepoint);
    rats_curve25519_donna(public2, private_key, rats_curve25519_basepoint);
    
    // Should be identical
    EXPECT_EQ(memcmp(public1, public2, 32), 0);
}
