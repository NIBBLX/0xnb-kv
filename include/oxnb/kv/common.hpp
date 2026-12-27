#pragma once

#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#if defined(__AVX2__)
#include <immintrin.h>
#define OXNB_KV_HAS_AVX2 1
#else
#define OXNB_KV_HAS_AVX2 0
#endif

namespace oxnb::kv {

enum class ValueType : uint8_t {
    String = 0,
    Hash   = 1,
    List   = 2,
    Set    = 3,
    ZSet   = 4,
    Stream = 5,
};

enum class EvictionPolicy : uint8_t {
    NoEviction  = 0,
    AllKeysLRU  = 1,
    VolatileLRU = 2,
    AllKeysLFU  = 3,
    VolatileLFU = 4,
};

inline const char* value_type_name(ValueType t) noexcept {
    switch (t) {
        case ValueType::String: return "string";
        case ValueType::Hash:   return "hash";
        case ValueType::List:   return "list";
        case ValueType::Set:    return "set";
        case ValueType::ZSet:   return "zset";
        case ValueType::Stream: return "stream";
    }
    return "none";
}

// Monotonic milliseconds (for LRU clock & latency) and wall seconds (for TTL)
inline uint64_t now_ms() noexcept {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

inline uint64_t now_ns() noexcept {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count());
}

inline uint64_t wall_ms() noexcept {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count());
}

inline uint32_t wall_sec() noexcept {
    return static_cast<uint32_t>(wall_ms() / 1000ULL);
}

// 16-bit LRU clock in seconds (wraps every ~18.2 hours; age computed via modular diff)
inline uint16_t lru_clock_16(uint64_t ms) noexcept {
    return static_cast<uint16_t>((ms / 1000ULL) & 0xFFFFU);
}

inline uint16_t lru_idle_sec(uint16_t now_clk, uint16_t item_clk) noexcept {
    return static_cast<uint16_t>(now_clk - item_clk);
}

// 0-Byte-Overhead 16-bit LFU packing inside SlotEntry::lru_clock:
//   [15:4] 12-bit last-decrement time in minutes (wraps every 4096 min ~ 68.2h)
//   [3:0]  4-bit Morris logarithmic frequency counter (0..15)
inline uint16_t lfu_now_min(uint64_t ms) noexcept {
    return static_cast<uint16_t>((ms / 60000ULL) & 0x0FFFU);
}

inline uint16_t lfu_init(uint64_t ms) noexcept {
    return static_cast<uint16_t>((lfu_now_min(ms) << 4) | 5U); // initial freq = 5
}

inline uint8_t lfu_decay_and_read(uint16_t packed, uint64_t ms, uint16_t& out_updated) noexcept {
    uint16_t now_m = lfu_now_min(ms);
    uint16_t ldt = static_cast<uint16_t>(packed >> 4);
    uint8_t cnt = static_cast<uint8_t>(packed & 0x0FU);
    uint16_t elapsed = static_cast<uint16_t>((now_m - ldt) & 0x0FFFU);
    if (elapsed > 0 && cnt > 0) {
        cnt = (elapsed >= cnt) ? 0 : static_cast<uint8_t>(cnt - elapsed);
    }
    out_updated = static_cast<uint16_t>((now_m << 4) | cnt);
    return cnt;
}

inline uint16_t lfu_touch(uint16_t packed, uint64_t ms, uint64_t rng_state) noexcept {
    uint16_t decayed = 0;
    uint8_t cnt = lfu_decay_and_read(packed, ms, decayed);
    if (cnt < 15) {
        // Probabilistic Morris increment: p = 1 / (1 << (cnt / 2))
        uint32_t shift = static_cast<uint32_t>(cnt >> 1);
        if ((rng_state & ((1ULL << shift) - 1ULL)) == 0) {
            ++cnt;
        }
    }
    return static_cast<uint16_t>((decayed & 0xFFF0U) | cnt);
}

// Fast wyhash-inspired 64-bit mixer (zero dependencies, high avalanche quality)
inline uint64_t wymix(uint64_t a, uint64_t b) noexcept {
    __uint128_t r = static_cast<__uint128_t>(a) * static_cast<__uint128_t>(b);
    return static_cast<uint64_t>(r) ^ static_cast<uint64_t>(r >> 64);
}

inline uint64_t wyhash_bytes(const void* data, size_t len, uint64_t seed = 0x9e3779b97f4a7c15ULL) noexcept {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    uint64_t h = seed ^ wymix(len, 0xa0761d6478bd642fULL);
    while (len >= 16) {
        uint64_t a, b;
        std::memcpy(&a, p, 8);
        std::memcpy(&b, p + 8, 8);
        h = wymix(h ^ a, b ^ 0xe7037ed1a0b428dbULL);
        p += 16;
        len -= 16;
    }
    uint64_t tail_a = 0, tail_b = 0;
    if (len > 8) {
        std::memcpy(&tail_a, p, 8);
        std::memcpy(&tail_b, p + len - 8, 8);
    } else if (len >= 4) {
        uint32_t lo, hi;
        std::memcpy(&lo, p, 4);
        std::memcpy(&hi, p + len - 4, 4);
        tail_a = (static_cast<uint64_t>(lo) << 32) | hi;
    } else if (len > 0) {
        tail_a = (static_cast<uint64_t>(p[0]) << 16) |
                 (static_cast<uint64_t>(p[len >> 1]) << 8) |
                 static_cast<uint64_t>(p[len - 1]);
    }
    return wymix(h ^ tail_a, tail_b ^ 0x8ebc6af09c88c6e3ULL);
}

inline uint64_t hash_sv(std::string_view sv) noexcept {
    return wyhash_bytes(sv.data(), sv.size());
}

// Redis-compatible {hash_tag} extraction for co-locating related keys on the same shard
inline std::string_view extract_hash_tag(std::string_view key) noexcept {
    size_t s = key.find('{');
    if (s == std::string_view::npos) return key;
    size_t e = key.find('}', s + 1);
    if (e == std::string_view::npos || e == s + 1) return key;
    return key.substr(s + 1, e - s - 1);
}

inline uint32_t shard_for_key(std::string_view key, uint32_t num_shards) noexcept {
    if (num_shards <= 1) return 0;
    std::string_view tag = extract_hash_tag(key);
    uint64_t h = wyhash_bytes(tag.data(), tag.size(), 0x517cc1b727220a95ULL);
    // Fast fastrange reduction (uniform without modulo division)
    return static_cast<uint32_t>((static_cast<__uint128_t>(static_cast<uint32_t>(h >> 32)) * num_shards) >> 32);
}

// Constant-time string comparison (prevents timing side-channels on AUTH)
inline bool constant_time_eq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff = static_cast<uint8_t>(diff | (static_cast<uint8_t>(a[i]) ^ static_cast<uint8_t>(b[i])));
    }
    return diff == 0;
}

// IEEE 802.3 CRC32 (table-free bitwise or 256-entry constexpr LUT for fast WAL/snapshot checksums)
struct Crc32Table {
    uint32_t entries[256]{};
    constexpr Crc32Table() noexcept {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
            }
            entries[i] = c;
        }
    }
};

inline constexpr Crc32Table kCrc32Table{};

inline uint32_t crc32_ieee(const void* data, size_t len, uint32_t seed = 0) noexcept {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    uint32_t c = seed ^ 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        c = kCrc32Table.entries[(c ^ p[i]) & 0xFFU] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFU;
}

} // namespace oxnb::kv
