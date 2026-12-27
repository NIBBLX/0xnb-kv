#pragma once

#include "oxnb/kv/common.hpp"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <vector>

namespace oxnb::kv {

struct alignas(16) SlotEntry {
    uint64_t handle    = kNullSlabHandle;
    uint32_t expire_at = 0; // 0 = persistent, >0 = epoch seconds
    uint16_t lru_clock = 0;
    ValueType type     = ValueType::String;
    uint8_t  flags     = 0; // for String: 1 = compact (u8 klen, u8 vlen), 0 = ext (u16 klen, u32 vlen)
};
static_assert(sizeof(SlotEntry) == 16, "SlotEntry must be exactly 16 bytes");

class SwissTable {
public:
    static constexpr uint8_t kEmpty   = 0x80U;
    static constexpr uint8_t kDeleted = 0xFEU;

#if OXNB_KV_HAS_AVX2
    static constexpr size_t kGroupWidth = 32;
#else
    static constexpr size_t kGroupWidth = 8;
#endif
    static constexpr size_t kMinCapacity = 64;

    SwissTable() { init_storage(kMinCapacity); }
    explicit SwissTable(size_t initial_cap) {
        size_t cap = kMinCapacity;
        while (cap < initial_cap) cap <<= 1;
        init_storage(cap);
    }

    static inline uint64_t h1(uint64_t hash) noexcept { return hash >> 7; }
    static inline uint8_t  h2(uint64_t hash) noexcept { return static_cast<uint8_t>(hash & 0x7FU); }

    static inline bool is_empty(uint8_t c) noexcept { return c == kEmpty; }
    static inline bool is_deleted(uint8_t c) noexcept { return c == kDeleted; }
    static inline bool is_full(uint8_t c) noexcept { return (c & 0x80U) == 0; }

    size_t size() const noexcept { return size_; }
    size_t capacity() const noexcept { return capacity_; }
    bool empty() const noexcept { return size_ == 0; }

    size_t table_bytes() const noexcept {
        return ctrl_.size() * sizeof(uint8_t) + slots_.size() * sizeof(SlotEntry);
    }

    void clear() noexcept {
        std::fill(ctrl_.begin(), ctrl_.end(), kEmpty);
        for (auto& s : slots_) s = SlotEntry{};
        size_ = 0;
        tombstones_ = 0;
        growth_left_ = max_load(capacity_);
    }

    // Find slot index for `key` with precomputed `hash`, or -1 if not found.
    // `get_key(const SlotEntry&)` returns std::string_view.
    void prefetch(uint64_t hash) const noexcept {
        if (capacity_ == 0) return;
        const size_t offset = static_cast<size_t>(h1(hash)) & (capacity_ - 1);
        __builtin_prefetch(ctrl_.data() + offset, 0, 1);
        __builtin_prefetch(slots_.data() + offset, 0, 1);
    }

    template <typename GetKeyFn>
    int64_t find(std::string_view key, uint64_t hash, GetKeyFn&& get_key) const noexcept {
        const uint8_t tag = h2(hash);
        const size_t mask = capacity_ - 1;
        size_t offset = static_cast<size_t>(h1(hash)) & mask;
        size_t step = kGroupWidth;

        while (true) {
            uint32_t match_mask = match_byte_mask(ctrl_.data() + offset, tag);
            while (match_mask != 0) {
                int bit = __builtin_ctz(match_mask);
                size_t idx = (offset + static_cast<size_t>(bit)) & mask;
                if (get_key(slots_[idx]) == key) {
                    return static_cast<int64_t>(idx);
                }
                match_mask &= (match_mask - 1);
            }
            if (match_empty_mask(ctrl_.data() + offset) != 0) {
                return -1;
            }
            offset = (offset + step) & mask;
            step += kGroupWidth;
        }
    }

    // Prepare slot for insertion. Returns {slot_idx, inserted_new}.
    // If key already exists, returns {existing_idx, false}.
    // If key does not exist, reserves a slot (rehashing if needed), sets ctrl_[idx] = h2,
    // increments size_, and returns {new_idx, true}. Caller MUST populate slots_[new_idx].
    template <typename GetKeyFn>
    std::pair<size_t, bool> prepare_insert(std::string_view key, uint64_t hash, GetKeyFn&& get_key) {
        if (growth_left_ == 0) {
            rehash_if_needed(get_key);
        }

        const uint8_t tag = h2(hash);
        const size_t mask = capacity_ - 1;
        size_t offset = static_cast<size_t>(h1(hash)) & mask;
        size_t step = kGroupWidth;
        int64_t first_deleted = -1;

        while (true) {
            uint32_t match_mask = match_byte_mask(ctrl_.data() + offset, tag);
            while (match_mask != 0) {
                int bit = __builtin_ctz(match_mask);
                size_t idx = (offset + static_cast<size_t>(bit)) & mask;
                if (get_key(slots_[idx]) == key) {
                    return {idx, false};
                }
                match_mask &= (match_mask - 1);
            }
            if (first_deleted < 0) {
                uint32_t del_mask = match_byte_mask(ctrl_.data() + offset, kDeleted);
                if (del_mask != 0) {
                    int bit = __builtin_ctz(del_mask);
                    first_deleted = static_cast<int64_t>((offset + static_cast<size_t>(bit)) & mask);
                }
            }
            uint32_t empty_mask = match_empty_mask(ctrl_.data() + offset);
            if (empty_mask != 0) {
                size_t target = 0;
                if (first_deleted >= 0) {
                    target = static_cast<size_t>(first_deleted);
                    --tombstones_;
                } else {
                    int bit = __builtin_ctz(empty_mask);
                    target = (offset + static_cast<size_t>(bit)) & mask;
                    --growth_left_;
                }
                set_ctrl(target, tag);
                ++size_;
                return {target, true};
            }
            offset = (offset + step) & mask;
            step += kGroupWidth;
        }
    }

    // Erase an existing slot index. Caller is responsible for freeing slots_[idx].handle first!
    void erase_at(size_t idx) noexcept {
        // Check if any slot in this group is kEmpty; if so, we can mark kEmpty directly
        // unless probing across groups requires kDeleted. Safe rule: always mark kDeleted,
        // or mark kEmpty only when the group containing `idx` has an kEmpty byte.
        // Note: With wrap-around groups, marking kDeleted is always 100% sound and
        // rehash_if_needed() cleans tombstones in O(N) when tombstones accumulate.
        set_ctrl(idx, kDeleted);
        slots_[idx] = SlotEntry{};
        --size_;
        ++tombstones_;
    }

    SlotEntry& slot(size_t idx) noexcept { return slots_[idx]; }
    const SlotEntry& slot(size_t idx) const noexcept { return slots_[idx]; }
    bool is_slot_full(size_t idx) const noexcept { return is_full(ctrl_[idx]); }

    template <typename GetKeyFn>
    void reserve(size_t min_items, GetKeyFn&& get_key) {
        size_t needed_cap = kMinCapacity;
        while (max_load(needed_cap) < min_items) {
            needed_cap <<= 1;
        }
        if (needed_cap > capacity_) {
            rehash(needed_cap, get_key);
        }
    }

private:
    std::vector<uint8_t> ctrl_;
    std::vector<SlotEntry> slots_;
    size_t capacity_ = 0;
    size_t size_ = 0;
    size_t tombstones_ = 0;
    size_t growth_left_ = 0;

    static constexpr size_t max_load(size_t cap) noexcept {
        return (cap * 7ULL) / 8ULL; // 87.5% load factor
    }

    void init_storage(size_t cap) {
        capacity_ = cap;
        ctrl_.assign(cap + kGroupWidth, kEmpty);
        slots_.assign(cap, SlotEntry{});
        size_ = 0;
        tombstones_ = 0;
        growth_left_ = max_load(cap);
    }

    inline void set_ctrl(size_t idx, uint8_t val) noexcept {
        ctrl_[idx] = val;
        if (idx < kGroupWidth) {
            ctrl_[idx + capacity_] = val;
        }
    }

    static inline uint32_t match_byte_mask(const uint8_t* group, uint8_t byte) noexcept {
#if OXNB_KV_HAS_AVX2
        __m256i g = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(group));
        __m256i b = _mm256_set1_epi8(static_cast<char>(byte));
        __m256i cmp = _mm256_cmpeq_epi8(g, b);
        return static_cast<uint32_t>(_mm256_movemask_epi8(cmp));
#else
        uint32_t mask = 0;
        for (size_t i = 0; i < kGroupWidth; ++i) {
            if (group[i] == byte) mask |= (1U << i);
        }
        return mask;
#endif
    }

    static inline uint32_t match_empty_mask(const uint8_t* group) noexcept {
        return match_byte_mask(group, kEmpty);
    }

    template <typename GetKeyFn>
    void rehash_if_needed(GetKeyFn&& get_key) {
        // If we have many tombstones and low live occupancy, rehash in-place at same capacity
        if (size_ <= max_load(capacity_) / 2) {
            rehash(capacity_, get_key);
        } else {
            rehash(capacity_ * 2, get_key);
        }
    }

    template <typename GetKeyFn>
    void rehash(size_t new_cap, GetKeyFn&& get_key) {
        std::vector<uint8_t> old_ctrl = std::move(ctrl_);
        std::vector<SlotEntry> old_slots = std::move(slots_);
        size_t old_cap = capacity_;

        init_storage(new_cap);
        const size_t mask = capacity_ - 1;

        for (size_t i = 0; i < old_cap; ++i) {
            if (!is_full(old_ctrl[i])) continue;
            std::string_view k = get_key(old_slots[i]);
            uint64_t h = hash_sv(k);
            uint8_t tag = h2(h);
            size_t offset = static_cast<size_t>(h1(h)) & mask;
            size_t step = kGroupWidth;
            while (true) {
                uint32_t em = match_empty_mask(ctrl_.data() + offset);
                if (em != 0) {
                    int bit = __builtin_ctz(em);
                    size_t target = (offset + static_cast<size_t>(bit)) & mask;
                    set_ctrl(target, tag);
                    slots_[target] = old_slots[i];
                    ++size_;
                    --growth_left_;
                    break;
                }
                offset = (offset + step) & mask;
                step += kGroupWidth;
            }
        }
    }
};

} // namespace oxnb::kv
