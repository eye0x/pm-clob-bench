// ===========================================================================
//  SeqlockBox.hpp
//  Generic SINGLE-WRITER seqlock (Boehm 2012): 64-bit words copied with
//  relaxed atomics and explicit fences. No data race under the C++ memory
//  model, and the same movs as a memcpy on x86.
//
//  Single writer by design: the feed has exactly one writer (its IO
//  thread), so a writer spinlock would only add a contended cache line on
//  the hot path.
// ===========================================================================
#ifndef MM_SEQLOCK_BOX_HPP
#define MM_SEQLOCK_BOX_HPP

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

namespace mm {

inline void CpuRelax() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#endif
}

template <class T>
class alignas(64) SeqlockBox {
    static_assert(std::is_trivially_copyable_v<T>, "T must be trivially copyable");
    static constexpr std::size_t kWords = (sizeof(T) + 7) / 8;

public:
    // Only ONE thread writes. Two writers would corrupt the counter; this
    // type is not meant for that case.
    void Store(const T& v) noexcept {
        std::uint64_t src[kWords] = {};
        std::memcpy(src, &v, sizeof(T));
        const std::uint64_t s = seq_.load(std::memory_order_relaxed);
        seq_.store(s + 1, std::memory_order_relaxed);            // odd
        std::atomic_thread_fence(std::memory_order_release);
        for (std::size_t i = 0; i < kWords; ++i) w_[i].store(src[i], std::memory_order_relaxed);
        seq_.store(s + 2, std::memory_order_release);            // even
    }

    // Reader: never blocks, retries if it catches a write in progress. false if
    // nothing was ever written or the writer is too fast (64 attempts).
    bool Load(T* out) const noexcept {
        for (int attempt = 0; attempt < 64; ++attempt) {
            const std::uint64_t before = seq_.load(std::memory_order_acquire);
            if (before & 1U) { CpuRelax(); continue; }
            std::uint64_t dst[kWords];
            for (std::size_t i = 0; i < kWords; ++i) dst[i] = w_[i].load(std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_acquire);
            if (seq_.load(std::memory_order_relaxed) == before) {
                if (before == 0) return false;
                std::memcpy(static_cast<void*>(out), dst, sizeof(T));
                return true;
            }
        }
        return false;
    }

    // Number of publications x 2: the reader compares it with the previous
    // value to know whether something is new without copying anything.
    std::uint64_t version() const noexcept { return seq_.load(std::memory_order_acquire); }

private:
    std::atomic<std::uint64_t> seq_{0};
    std::atomic<std::uint64_t> w_[kWords]{};
};

}  // namespace mm

#endif  // MM_SEQLOCK_BOX_HPP
