#pragma once

/**
 * @file send_queue.h
 * @brief Messages waiting for a byte-stream transport, by lane, sealed as they leave.
 *
 * A connection carries every subsystem's traffic at once, and one of them moving a
 * file must not hold up another's ping. So queued messages are not one FIFO but one
 * per *lane* — one per MessageType — and the queue decides at each step which lane
 * goes next:
 *
 *   - lanes of a more urgent Priority always go first (see priority_of);
 *   - lanes of the same priority take turns, one message each, so a subsystem with
 *     a deep backlog cannot starve another one beside it;
 *   - within a lane the order is exactly the order of push().
 *
 * That last line is the whole ordering guarantee a connection gives: messages of
 * one type arrive in the order they were sent; messages of different types may be
 * reordered against each other. A lane is a type and not a (type, channel) pair on
 * purpose: an application's channels are one lane, so everything it sends keeps
 * the order it was sent in — code that sends a "done" on one channel after data on
 * another is entitled to have it arrive last, and did before lanes existed.
 *
 * Live messages (SendOptions::lifetime) are the exception, by request: a type's
 * live messages of each rank (SendOptions::rank) are a lane of their own,
 * scheduled at Priority::Live — a lower rank's lanes strictly before a higher
 * one's — and outside the order of the type's reliable ones. One whose deadline has passed by the time
 * its turn comes is dropped there and then, unsealed — the one point in a byte
 * stream where a message can still vanish without a trace. One sent with a tag
 * leaves word of which it was (take_outcomes): sealed, it is on the stream, as
 * good as delivered; dropped, given up on.
 *
 * What makes the scheduling worth anything is *when* a message is sealed. A
 * stream's nonces run in lockstep at both ends, so a message encrypted early can
 * no longer be overtaken — or dropped — without breaking every one behind it. So
 * messages wait here in the clear and are sealed by seal_next() only at the moment
 * the transport is ready to write them, which keeps everything still waiting free
 * to be reordered.
 *
 * Storage is chosen per message size:
 *   - small messages (up to kPackLimit) are packed back to back into shared chunks,
 *     so a stream of chatter allocates nothing in the steady state; on the way out
 *     each is copied into the send buffer and sealed there;
 *   - a large one gets a chunk of its own, laid out as the block it will become —
 *     room for the length prefix in front, room for the tag behind — so it is
 *     sealed where it lies and handed to the send buffer without a copy.
 *
 * Not thread-safe: owned by one transport, on one reactor thread.
 */

#include "librats/core/bytes.h"
#include "librats/core/chained_send_buffer.h"
#include "librats/core/ring_buffer.h"
#include "librats/core/types.h"
#include "librats/security/session.h"
#include "librats/transport/priority.h"
#include "librats/wire/frame.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace librats {

class SendQueue {
public:
    /// Messages (header + payload) up to this size are packed together and copied
    /// on the way out; larger ones are sealed in a chunk of their own.
    static constexpr size_t kPackLimit = ChainedSendBuffer::kScratchCapacity;
    /// Bytes in front of each queued message: its size while it waits, its block
    /// length prefix once it leaves.
    static constexpr size_t kRecordHeader = framer::kLengthPrefixSize;
    /// Capacity of a chunk small messages are packed into once a lane has a
    /// backlog: a few dozen of them. A lane with nothing queued starts smaller,
    /// since most of the time it carries one message and is drained the same turn.
    static constexpr size_t kPackChunk      = 4 * 1024;
    static constexpr size_t kFirstPackChunk = kPackLimit + kRecordHeader;
    /// Drained pack chunks kept for re-use, shared by every queue on the thread —
    /// so a steady stream of small messages allocates nothing, while a connection
    /// that has gone quiet holds no spare memory of its own.
    static constexpr size_t kMaxPooledChunks = 4;
    /// Chunk slots a drained lane keeps for its next burst. Past this the array a
    /// backlog grew is handed back.
    static constexpr size_t kMaxRetainedSlots = 64;

    /// Free this thread's pool. A thread that ran queues calls it on its way out,
    /// once the last of them is gone (see send_queue.cpp for why the pool cannot
    /// simply free itself at thread exit).
    static void release_pooled_chunks();

    /// Bytes seal() appends — room every large message's chunk keeps behind it.
    /// Set once the session exists, before the first push().
    void set_seal_room(size_t bytes) noexcept { seal_room_ = bytes; }

    /// Queue one message on its lane: the reliable lane of its type, or — with a
    /// deadline — the type's live one of `rank` (past the last: the last), where a
    /// nonzero `tag` asks for its outcome.
    void push(FrameHeader header, ByteView payload, Deadline deadline = {}, uint64_t tag = 0,
              uint8_t rank = 0);

    bool   empty()     const noexcept { return count_ == 0; }
    /// Messages queued.
    size_t count()     const noexcept { return count_; }
    /// Bytes queued: header + payload of every message.
    size_t size()      const noexcept { return bytes_; }
    /// Memory the queue holds, spare capacity included — what a backlog mark weighs.
    size_t allocated() const noexcept { return allocated_; }
    /// Chunk slots the lanes hold, in use or spare. Bounded by the backlog, not by
    /// how much has ever gone through: what a long transfer must not grow.
    size_t slots() const noexcept {
        size_t n = 0;
        for (const Lane& lane : lanes_) n += lane.chunks.capacity();
        return n;
    }

    /// Frame and seal the next message in scheduling order as one block —
    /// `[u32 length][sealed message]` — onto the end of `out`, under `nonce`.
    /// Live messages whose deadline is at or before `now` are dropped on the way.
    /// False when that left nothing to seal; `nonce` is then unused. `session`
    /// must append no more than the seal room.
    bool seal_next(const Session& session, uint64_t nonce, ChainedSendBuffer& out, Deadline now);

    /// Whether any live message is queued — whether seal_next() needs a `now`.
    bool has_live() const noexcept { return live_queued_ > 0; }
    /// Live messages pushed, and dropped as expired, since the queue was made.
    uint64_t live_sent()    const noexcept { return live_sent_; }
    uint64_t live_expired() const noexcept { return live_expired_; }

    /// What became of the tagged live messages sealed or dropped since the last
    /// take, in the order they were.
    std::vector<LiveOutcome> take_outcomes() noexcept { return std::exchange(outcomes_, {}); }

private:
    static constexpr uint32_t kNone = UINT32_MAX;
    /// What lanes are scheduled by: the priorities, with Priority::Live split into
    /// one class per rank.
    static constexpr size_t kLiveRanks = SendOptions::kLiveRanks;
    static constexpr size_t kClasses   = kPriorityCount + kLiveRanks - 1;

    struct Lane {
        MessageType        type = MessageType::App;
        bool               live = false;
        uint8_t            rank = 0;    ///< of a live lane
        /// Its scheduling class: its priority, or for a live lane its rank's.
        uint8_t            schedule_class = 0;
        /// Chunks holding this lane's messages, oldest first; in use from `head`.
        std::vector<Bytes> chunks;
        size_t             head   = 0;
        size_t             offset = 0;      ///< read position in chunks[head]
        bool               tail_packs = false;  ///< chunks.back() takes small messages
        /// A live lane: each queued message's deadline and tag, in queue order.
        struct Live {
            Deadline deadline{};
            uint64_t tag = 0;
        };
        RingBuffer<Live>   live_queue;
        /// Its place in its class's ring of lanes with something queued.
        bool               active = false;
        uint32_t           next   = kNone;

        bool empty() const noexcept { return head == chunks.size(); }
    };

    uint32_t lane_for(MessageType type, bool live, uint8_t rank);   ///< its slot in lanes_, made on first use
    uint8_t* reserve_packed(Lane& lane, size_t bytes);  ///< room at the tail of a pack chunk
    void     retire_front(Lane& lane);   ///< drop a drained pack chunk, pooling it for re-use
    void     next_chunk(Lane& lane) noexcept;   ///< step past a chunk of its own, handed on
    void     seal_front(Lane& lane, const Session& session, uint64_t nonce, ChainedSendBuffer& out);
    void     drop_front(Lane& lane);     ///< an expired live message, never sealed
    /// The front of a live lane is sealed (`delivered`) or dropped: off its queue.
    void     settle_live(Lane& lane, bool delivered);

    void     activate(uint32_t index) noexcept;   ///< append to its class's ring
    uint32_t next_lane() noexcept;                ///< pop the ring front of the most urgent class

    static constexpr std::array<uint32_t, kClasses> kNoLanes = [] {
        std::array<uint32_t, kClasses> rings{};
        for (uint32_t& ring : rings) ring = kNone;   // fill() is constexpr only from C++20
        return rings;
    }();

    /// One per type that has ever queued anything here, and one more for each type
    /// and rank that has queued a live message — a handful, so found by a scan
    /// rather than a map.
    std::vector<Lane>                      lanes_;
    uint32_t                               last_ = kNone;  ///< the lane push() last used
    std::array<uint32_t, kClasses>         ring_head_ = kNoLanes;
    std::array<uint32_t, kClasses>         ring_tail_ = kNoLanes;
    size_t                                 seal_room_ = 0;
    size_t                                 count_     = 0;
    size_t                                 bytes_     = 0;
    size_t                                 allocated_ = 0;
    size_t                                 live_queued_  = 0;
    uint64_t                               live_sent_    = 0;
    uint64_t                               live_expired_ = 0;
    std::vector<LiveOutcome>               outcomes_;
};

} // namespace librats
