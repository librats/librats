#include "framework/alloc_track.h"

#include <cstdlib>
#include <new>

#if defined(_WIN32)
#  include <malloc.h>
#  define BENCH_USABLE_SIZE(p) _msize(p)
#elif defined(__APPLE__)
#  include <malloc/malloc.h>
#  define BENCH_USABLE_SIZE(p) malloc_size(p)
#else
#  include <malloc.h>
#  define BENCH_USABLE_SIZE(p) malloc_usable_size(p)
#endif

namespace track {

Stats g_stats;

void reset() { g_stats = Stats{}; }

Stats snapshot() { return g_stats; }

namespace {
class CountedResource final : public std::pmr::memory_resource {
    void* do_allocate(std::size_t bytes, std::size_t align) override {
        return ::operator new(bytes, std::align_val_t{align});
    }
    void do_deallocate(void* p, std::size_t bytes, std::size_t align) override {
        ::operator delete(p, bytes, std::align_val_t{align});
    }
    bool do_is_equal(const std::pmr::memory_resource& other) const noexcept override {
        return this == &other;
    }
};
}  // namespace

std::pmr::memory_resource* counted_resource() {
    static CountedResource resource;
    return &resource;
}

}  // namespace track

namespace {

inline void* tracked_alloc(std::size_t n) {
    // A zero-sized new must still return a unique pointer.
    void* p = std::malloc(n ? n : 1);
    if (!p) return nullptr;
    const std::size_t got = BENCH_USABLE_SIZE(p);
    track::g_stats.allocs += 1;
    track::g_stats.bytes += got;
    track::g_stats.live += static_cast<std::int64_t>(got);
    if (track::g_stats.live > track::g_stats.peak) track::g_stats.peak = track::g_stats.live;
    return p;
}

inline void tracked_free(void* p) noexcept {
    if (!p) return;
    track::g_stats.frees += 1;
    track::g_stats.live -= static_cast<std::int64_t>(BENCH_USABLE_SIZE(p));
    std::free(p);
}

// The aligned forms. std::pmr's new_delete_resource goes through them (MSVC's always does),
// so without them a pmr container's heap would go uncounted.
#if defined(_WIN32)
inline void* aligned_block(std::size_t n, std::size_t align) { return _aligned_malloc(n, align); }
inline std::size_t aligned_size(void* p, std::size_t align) { return _aligned_msize(p, align, 0); }
inline void aligned_release(void* p) { _aligned_free(p); }
#else
inline void* aligned_block(std::size_t n, std::size_t align) {
    void* p = nullptr;
    return posix_memalign(&p, align < sizeof(void*) ? sizeof(void*) : align, n) == 0 ? p : nullptr;
}
inline std::size_t aligned_size(void* p, std::size_t) { return BENCH_USABLE_SIZE(p); }
inline void aligned_release(void* p) { std::free(p); }
#endif

inline void* tracked_alloc_aligned(std::size_t n, std::align_val_t al) {
    const auto align = static_cast<std::size_t>(al);
    void* p = aligned_block(n ? n : 1, align);
    if (!p) return nullptr;
    const std::size_t got = aligned_size(p, align);
    track::g_stats.allocs += 1;
    track::g_stats.bytes += got;
    track::g_stats.live += static_cast<std::int64_t>(got);
    if (track::g_stats.live > track::g_stats.peak) track::g_stats.peak = track::g_stats.live;
    return p;
}

inline void tracked_free_aligned(void* p, std::align_val_t al) noexcept {
    if (!p) return;
    track::g_stats.frees += 1;
    track::g_stats.live -= static_cast<std::int64_t>(aligned_size(p, static_cast<std::size_t>(al)));
    aligned_release(p);
}

}  // namespace

void* operator new(std::size_t n) {
    void* p = tracked_alloc(n);
    if (!p) throw std::bad_alloc();
    return p;
}
void* operator new[](std::size_t n) {
    void* p = tracked_alloc(n);
    if (!p) throw std::bad_alloc();
    return p;
}
void* operator new(std::size_t n, const std::nothrow_t&) noexcept { return tracked_alloc(n); }
void* operator new[](std::size_t n, const std::nothrow_t&) noexcept { return tracked_alloc(n); }

void operator delete(void* p) noexcept { tracked_free(p); }
void operator delete[](void* p) noexcept { tracked_free(p); }
void operator delete(void* p, std::size_t) noexcept { tracked_free(p); }
void operator delete[](void* p, std::size_t) noexcept { tracked_free(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { tracked_free(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { tracked_free(p); }

void* operator new(std::size_t n, std::align_val_t al) {
    void* p = tracked_alloc_aligned(n, al);
    if (!p) throw std::bad_alloc();
    return p;
}
void* operator new[](std::size_t n, std::align_val_t al) {
    void* p = tracked_alloc_aligned(n, al);
    if (!p) throw std::bad_alloc();
    return p;
}
void* operator new(std::size_t n, std::align_val_t al, const std::nothrow_t&) noexcept {
    return tracked_alloc_aligned(n, al);
}
void* operator new[](std::size_t n, std::align_val_t al, const std::nothrow_t&) noexcept {
    return tracked_alloc_aligned(n, al);
}

void operator delete(void* p, std::align_val_t al) noexcept { tracked_free_aligned(p, al); }
void operator delete[](void* p, std::align_val_t al) noexcept { tracked_free_aligned(p, al); }
void operator delete(void* p, std::size_t, std::align_val_t al) noexcept { tracked_free_aligned(p, al); }
void operator delete[](void* p, std::size_t, std::align_val_t al) noexcept { tracked_free_aligned(p, al); }
void operator delete(void* p, std::align_val_t al, const std::nothrow_t&) noexcept {
    tracked_free_aligned(p, al);
}
void operator delete[](void* p, std::align_val_t al, const std::nothrow_t&) noexcept {
    tracked_free_aligned(p, al);
}
