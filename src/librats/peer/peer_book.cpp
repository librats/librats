#include "librats/peer/peer_book.h"

#include <degitx/json/bind.hpp>
#include <degitx/json/parse.hpp>
#include <degitx/sys/file.hpp>

#include <algorithm>
#include <format>
#include <iterator>
#include <optional>
#include <unordered_set>

namespace librats {

namespace json = degitx::json;

namespace {

// One element of the backing file. Every field may be absent (it keeps its default): a book
// written before the metadata existed has only ip and port, and "id" is omitted for a peer we
// never connected to.
struct StoredPeer {
    std::string ip;
    uint16_t port = 0;
    std::optional<std::string> id;
    uint64_t first_seen = 0;
    uint64_t last_seen = 0;
    uint64_t last_connected = 0;
    uint32_t connect_count = 0;
    uint32_t fail_streak = 0;
};
DEGITX_JSON_FIELDS(StoredPeer, ip, port, id, first_seen, last_seen, last_connected, connect_count,
                   fail_streak);

constexpr json::DecodeOptions kStoredPeerOptions{.missing_fields = json::MissingFields::keep};

// "best first" ordering: returns true if a ranks strictly before b.
bool better(const PeerRecord& a, const PeerRecord& b) {
    const bool ca = a.last_connected > 0;
    const bool cb = b.last_connected > 0;
    if (ca != cb) {
        return ca; // ever-connected first
    }
    if (a.last_connected != b.last_connected) {
        return a.last_connected > b.last_connected;
    }
    if (a.connect_count != b.connect_count) {
        return a.connect_count > b.connect_count;
    }
    if (a.fail_streak != b.fail_streak) {
        return a.fail_streak < b.fail_streak;
    }
    return a.last_seen > b.last_seen;
}

bool is_stale(const PeerRecord& r, uint64_t now, uint64_t max_age_secs) {
    return max_age_secs > 0 && r.last_seen > 0 && now > r.last_seen &&
           (now - r.last_seen) > max_age_secs;
}

std::optional<PeerRecord> to_record(const StoredPeer& stored) {
    const auto ip = IpAddress::parse(stored.ip);
    if (!ip || stored.port == 0) {
        return std::nullopt; // need a valid numeric ip + port
    }
    PeerRecord r;
    r.address = Address{.ip = *ip, .port = stored.port};
    if (stored.id) {
        if (auto id = PeerId::from_hex(*stored.id)) {
            r.id = *id;
        }
    }
    r.first_seen = stored.first_seen;
    r.last_seen = stored.last_seen;
    r.last_connected = stored.last_connected;
    r.connect_count = stored.connect_count;
    r.fail_streak = stored.fail_streak;
    return r;
}

StoredPeer to_stored(const PeerRecord& r) {
    StoredPeer stored{.ip = r.address.ip.to_string(),
                      .port = r.address.port,
                      .id = std::nullopt,
                      .first_seen = r.first_seen,
                      .last_seen = r.last_seen,
                      .last_connected = r.last_connected,
                      .connect_count = r.connect_count,
                      .fail_streak = r.fail_streak};
    if (!r.id.is_zero()) {
        stored.id = r.id.to_hex();
    }
    return stored;
}

} // namespace

Status PeerBook::load() {
    if (path_.empty()) {
        return {};
    }
    auto text = degitx::sys::read_file(path_);
    if (!text) {
        if (text.error() == Errc::not_found) {
            return {};
        }
        return std::move(text).error().with_context("reading the peer book {}", path_);
    }
    auto root = json::parse(*text);
    if (!root) {
        return std::move(root).error().with_context("peer book {}", path_);
    }
    if (!root->is_array()) {
        return Error{Errc::parse_error, std::format("peer book {}: expected an array, got {}",
                                                    path_, json::to_string(root->kind()))};
    }

    const std::lock_guard lock(mutex_);
    for (const json::Value& element : root->elements()) {
        StoredPeer stored;
        if (!json::from_value(element, stored, kStoredPeerOptions)) {
            continue;
        }
        if (auto record = to_record(stored)) {
            records_[record->address] = *record;
        }
    }
    return {};
}

Status PeerBook::save() const {
    if (path_.empty()) {
        return {};
    }
    // A copy, so that nobody waits for what is made of it.
    const std::vector<PeerRecord> all = records();
    std::vector<StoredPeer> stored;
    stored.reserve(all.size());
    std::ranges::transform(all, std::back_inserter(stored), to_stored);
    const std::string text = json::write(stored, {.indent = 2});
    if (auto written = degitx::sys::write_file_atomic(path_, text); !written) {
        return std::move(written).error().with_context("writing the peer book {}", path_);
    }
    return {};
}

void PeerBook::note_connected(const Address& address, const PeerId& id, uint64_t now) {
    const std::lock_guard lock(mutex_);
    PeerRecord& r = records_[address];
    if (r.first_seen == 0) {
        r.first_seen = now;
    }
    r.address = address;
    if (!id.is_zero()) {
        r.id = id;
    }
    r.last_seen = now;
    r.last_connected = now;
    r.connect_count++;
    r.fail_streak = 0;
}

void PeerBook::note_failure(const Address& address, uint64_t /*now*/) {
    const std::lock_guard lock(mutex_);
    auto it = records_.find(address);
    if (it == records_.end()) {
        return; // only track failures for peers we already know
    }
    // Deliberately does NOT refresh last_seen: a peer that only ever fails must
    // still age out (otherwise repeated give-ups would keep it forever "fresh").
    it->second.fail_streak++;
}

void PeerBook::note_seen(const Address& address, uint64_t now) {
    const std::lock_guard lock(mutex_);
    PeerRecord& r = records_[address];
    if (r.first_seen == 0) {
        r.first_seen = now;
    }
    r.address = address;
    r.last_seen = now;
}

bool PeerBook::remove(const Address& address) {
    const std::lock_guard lock(mutex_);
    return records_.erase(address) > 0;
}

std::vector<Address> PeerBook::best(size_t n, uint64_t now, uint64_t max_age_secs) const {
    const std::lock_guard lock(mutex_);
    std::vector<const PeerRecord*> recs;
    recs.reserve(records_.size());
    for (const auto& [key, r] : records_) {
        if (!is_stale(r, now, max_age_secs)) {
            recs.push_back(&r);
        }
    }

    std::ranges::sort(recs,
                      [](const PeerRecord* a, const PeerRecord* b) { return better(*a, *b); });

    std::vector<Address> out;
    for (const PeerRecord* r : recs) {
        if (out.size() >= n) {
            break;
        }
        out.push_back(r->address);
    }
    return out;
}

size_t PeerBook::prune(uint64_t now, uint64_t max_age_secs, size_t max_size) {
    const std::lock_guard lock(mutex_);
    const size_t before = records_.size();

    if (max_age_secs > 0) {
        for (auto it = records_.begin(); it != records_.end();) {
            if (is_stale(it->second, now, max_age_secs)) {
                it = records_.erase(it);
            } else {
                ++it;
            }
        }
    }

    if (max_size > 0 && records_.size() > max_size) {
        std::vector<const PeerRecord*> recs;
        recs.reserve(records_.size());
        for (const auto& [key, r] : records_) {
            recs.push_back(&r);
        }
        std::ranges::sort(recs,
                          [](const PeerRecord* a, const PeerRecord* b) { return better(*a, *b); });
        std::unordered_set<Address> keep;
        keep.reserve(max_size);
        for (size_t i = 0; i < max_size; ++i) {
            keep.insert(recs[i]->address);
        }
        for (auto it = records_.begin(); it != records_.end();) {
            if (keep.contains(it->first)) {
                ++it;
            } else {
                it = records_.erase(it);
            }
        }
    }

    return before - records_.size();
}

std::vector<Address> PeerBook::all() const {
    const std::lock_guard lock(mutex_);
    std::vector<Address> out;
    out.reserve(records_.size());
    for (const auto& [key, r] : records_) {
        out.push_back(r.address);
    }
    return out;
}

std::vector<PeerRecord> PeerBook::records() const {
    const std::lock_guard lock(mutex_);
    std::vector<PeerRecord> out;
    out.reserve(records_.size());
    for (const auto& [key, r] : records_) {
        out.push_back(r);
    }
    return out;
}

size_t PeerBook::size() const {
    const std::lock_guard lock(mutex_);
    return records_.size();
}

} // namespace librats
