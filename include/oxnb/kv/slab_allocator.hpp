#pragma once

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <vector>

namespace oxnb::kv {

// 48-bit-payload SlabHandle packed into uint64_t:
//   [63:56] class_idx (0..15 = slab class, 254 = large alloc, 255 = null)
//   [55:32] chunk_idx (24 bits)
//   [31:0]  slot_idx  (32 bits)
inline constexpr uint64_t kNullSlabHandle = 0xFF00000000000000ULL;

class SlabAllocator {
public:
    static constexpr size_t kNumClasses = 21;
    static constexpr size_t kChunkBytes = 64 * 1024; // 64 KiB per slab chunk
    static constexpr uint8_t kLargeClass = 254;
    static constexpr uint8_t kNullClass  = 255;

    static constexpr std::array<uint16_t, kNumClasses> kClassSizes = {
        16, 24, 32, 40, 48, 56, 64, 72, 80, 96, 128,
        192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096
    };

    SlabAllocator() = default;
    ~SlabAllocator() = default;

    SlabAllocator(const SlabAllocator&) = delete;
    SlabAllocator& operator=(const SlabAllocator&) = delete;
    SlabAllocator(SlabAllocator&&) noexcept = default;
    SlabAllocator& operator=(SlabAllocator&&) noexcept = default;

    static inline uint8_t class_for_size(size_t bytes) noexcept {
        for (uint8_t i = 0; i < kNumClasses; ++i) {
            if (bytes <= kClassSizes[i]) return i;
        }
        return kLargeClass;
    }

    static inline uint64_t make_handle(uint8_t cls, uint32_t chunk, uint32_t slot) noexcept {
        return (static_cast<uint64_t>(cls) << 56) |
               (static_cast<uint64_t>(chunk & 0xFFFFFFU) << 32) |
               static_cast<uint64_t>(slot);
    }

    static inline uint8_t handle_class(uint64_t h) noexcept {
        return static_cast<uint8_t>(h >> 56);
    }

    static inline uint32_t handle_chunk(uint64_t h) noexcept {
        return static_cast<uint32_t>((h >> 32) & 0xFFFFFFU);
    }

    static inline uint32_t handle_slot(uint64_t h) noexcept {
        return static_cast<uint32_t>(h & 0xFFFFFFFFU);
    }

    // Allocate a block of at least `bytes` and return handle + writable pointer
    uint64_t alloc(size_t bytes, uint8_t** out_ptr = nullptr) {
        if (bytes == 0) bytes = 1;
        uint8_t cls = class_for_size(bytes);
        if (cls == kLargeClass) {
            uint32_t id = 0;
            auto buf = std::make_unique<uint8_t[]>(bytes);
            uint8_t* raw = buf.get();
            if (!large_free_ids_.empty()) {
                id = large_free_ids_.back();
                large_free_ids_.pop_back();
                large_blocks_[id] = std::move(buf);
                large_sizes_[id] = bytes;
            } else {
                id = static_cast<uint32_t>(large_blocks_.size());
                large_blocks_.push_back(std::move(buf));
                large_sizes_.push_back(bytes);
            }
            live_bytes_ += bytes;
            large_live_bytes_ += bytes;
            if (out_ptr) *out_ptr = raw;
            return make_handle(kLargeClass, 0, id);
        }

        auto& fl = free_lists_[cls];
        if (!fl.empty()) {
            uint64_t h = fl.back();
            fl.pop_back();
            live_bytes_ += kClassSizes[cls];
            if (out_ptr) *out_ptr = ptr(h);
            return h;
        }

        // Need a new slot from current active chunk or allocate a new 64 KiB chunk
        uint16_t slot_sz = kClassSizes[cls];
        uint32_t slots_per_chunk = static_cast<uint32_t>(kChunkBytes / slot_sz);
        auto& active = active_chunks_[cls];
        if (active.chunk_idx == UINT32_MAX || active.next_slot >= slots_per_chunk) {
            uint32_t new_chunk_idx = static_cast<uint32_t>(chunks_.size());
            chunks_.push_back(std::make_unique<uint8_t[]>(kChunkBytes));
            arena_bytes_ += kChunkBytes;
            active.chunk_idx = new_chunk_idx;
            active.next_slot = 0;
        }

        uint32_t slot = active.next_slot++;
        uint64_t h = make_handle(cls, active.chunk_idx, slot);
        live_bytes_ += slot_sz;
        if (out_ptr) {
            *out_ptr = chunks_[active.chunk_idx].get() + static_cast<size_t>(slot) * slot_sz;
        }
        return h;
    }

    uint8_t* ptr(uint64_t h) noexcept {
        uint8_t cls = handle_class(h);
        if (cls == kNullClass) return nullptr;
        if (cls == kLargeClass) {
            uint32_t id = handle_slot(h);
            return (id < large_blocks_.size()) ? large_blocks_[id].get() : nullptr;
        }
        uint32_t c = handle_chunk(h);
        uint32_t s = handle_slot(h);
        return chunks_[c].get() + static_cast<size_t>(s) * kClassSizes[cls];
    }

    const uint8_t* ptr(uint64_t h) const noexcept {
        uint8_t cls = handle_class(h);
        if (cls == kNullClass) return nullptr;
        if (cls == kLargeClass) {
            uint32_t id = handle_slot(h);
            return (id < large_blocks_.size()) ? large_blocks_[id].get() : nullptr;
        }
        uint32_t c = handle_chunk(h);
        uint32_t s = handle_slot(h);
        return chunks_[c].get() + static_cast<size_t>(s) * kClassSizes[cls];
    }

    void free_block(uint64_t h) noexcept {
        if (h == kNullSlabHandle) return;
        uint8_t cls = handle_class(h);
        if (cls == kNullClass) return;
        if (cls == kLargeClass) {
            uint32_t id = handle_slot(h);
            if (id < large_blocks_.size() && large_blocks_[id]) {
                size_t sz = large_sizes_[id];
                large_blocks_[id].reset();
                large_sizes_[id] = 0;
                large_free_ids_.push_back(id);
                live_bytes_ -= sz;
                large_live_bytes_ -= sz;
            }
            return;
        }
        free_lists_[cls].push_back(h);
        live_bytes_ -= kClassSizes[cls];
    }

    void clear() noexcept {
        chunks_.clear();
        for (auto& fl : free_lists_) fl.clear();
        for (auto& ac : active_chunks_) {
            ac.chunk_idx = UINT32_MAX;
            ac.next_slot = 0;
        }
        large_blocks_.clear();
        large_sizes_.clear();
        large_free_ids_.clear();
        live_bytes_ = 0;
        arena_bytes_ = 0;
        large_live_bytes_ = 0;
    }

    size_t live_bytes() const noexcept { return live_bytes_; }
    size_t allocated_bytes() const noexcept { return arena_bytes_ + large_live_bytes_; }

private:
    struct ActiveChunk {
        uint32_t chunk_idx = UINT32_MAX;
        uint32_t next_slot = 0;
    };

    std::vector<std::unique_ptr<uint8_t[]>> chunks_;
    std::array<ActiveChunk, kNumClasses> active_chunks_{};
    std::array<std::vector<uint64_t>, kNumClasses> free_lists_{};

    std::vector<std::unique_ptr<uint8_t[]>> large_blocks_;
    std::vector<size_t> large_sizes_;
    std::vector<uint32_t> large_free_ids_;

    size_t live_bytes_ = 0;
    size_t arena_bytes_ = 0;
    size_t large_live_bytes_ = 0;
};

} // namespace oxnb::kv
