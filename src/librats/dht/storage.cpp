#include "librats/dht/storage.h"

#include <degitx/core/encoding.hpp>
#include <degitx/crypto/memory.hpp>
#include <degitx/crypto/sha1.hpp>
#include <degitx/sys/random.hpp>

#include <algorithm>
#include <span>

namespace librats {
namespace dht {

// ---- TokenManager ----------------------------------------------------------

void TokenManager::maybe_rotate(TimePointSys now) {
    if (!initialized_) {
        degitx::sys::secure_random(std::as_writable_bytes(std::span{secret_}));
        prev_secret_ = secret_;
        rotated_at_ = now;
        initialized_ = true;
        return;
    }
    if (now - rotated_at_ >= kRotateInterval) {
        prev_secret_ = secret_;
        degitx::sys::secure_random(std::as_writable_bytes(std::span{secret_}));
        rotated_at_ = now;
    }
}

std::string TokenManager::compute(const Address& querier, const InfoHash& info_hash,
                                  const std::array<uint8_t, 16>& secret) const {
    // Port is deliberately excluded — a NAT may show a different source port on the
    // follow-up announce, but the address stays the same.
    const ByteView ip = querier.ip.bytes();
    degitx::crypto::Sha1 hash;
    hash.update(std::as_bytes(std::span{secret}));
    hash.update(std::as_bytes(std::span{ip.data(), ip.size()}));
    hash.update(std::as_bytes(std::span{info_hash}));
    return degitx::hex_encode(hash.finish());
}

std::string TokenManager::generate(const Address& querier, const InfoHash& info_hash, TimePointSys now) {
    maybe_rotate(now);
    return compute(querier, info_hash, secret_);
}

bool TokenManager::verify(const Address& querier, const InfoHash& info_hash,
                          const std::string& token, TimePointSys now) {
    if (token.empty()) return false;
    maybe_rotate(now);
    // Constant time: how much of a guessed token matched must not show in the reply time.
    const auto matches = [&](const std::array<uint8_t, 16>& secret) {
        const std::string expected = compute(querier, info_hash, secret);
        return degitx::crypto::constant_time_equal(
            std::as_bytes(std::span{token.data(), token.size()}),
            std::as_bytes(std::span{expected.data(), expected.size()}));
    };
    return matches(secret_) || matches(prev_secret_);
}

// ---- PeerStore -------------------------------------------------------------

void PeerStore::store(const InfoHash& info_hash, const Address& peer, TimePointSys now) {
    auto& peers = table_[info_hash];
    for (auto& e : peers) {
        if (e.peer == peer) {  // already known → just refresh its timestamp
            e.added = now;
            return;
        }
    }
    peers.push_back({peer, now});
    if (peers.size() > kMaxPeersPerHash) peers.erase(peers.begin());  // drop the oldest
}

std::vector<Address> PeerStore::get(const InfoHash& info_hash, std::size_t max) const {
    std::vector<Address> out;
    auto it = table_.find(info_hash);
    if (it == table_.end()) return out;
    for (const auto& e : it->second) {
        out.push_back(e.peer);
        if (out.size() >= max) break;
    }
    return out;
}

void PeerStore::expire(TimePointSys now) {
    for (auto it = table_.begin(); it != table_.end();) {
        auto& peers = it->second;
        peers.erase(std::remove_if(peers.begin(), peers.end(),
                        [&](const Entry& e) { return now - e.added > kPeerTtl; }),
                    peers.end());
        if (peers.empty()) it = table_.erase(it);
        else ++it;
    }
}

} // namespace dht
} // namespace librats
