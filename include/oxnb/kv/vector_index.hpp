#pragma once

#include "oxnb/kv/common.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#if OXNB_KV_HAS_AVX2
#include <immintrin.h>
#endif

namespace oxnb::kv {

// ============================================================================
// 1. Clean-Room HyperLogLog (p=14 -> 16,384 registers, 16 KiB, ~0.81% std err)
// ============================================================================
struct HyperLogLog {
    static constexpr uint32_t kP = 14;
    static constexpr size_t   kM = 1ULL << kP; // 16384 registers
    static constexpr char     kMagic[4] = {'O', 'H', 'L', 'L'};
    static constexpr size_t   kSerializedSize = 4 + kM;

    static inline uint64_t hash64(std::string_view s) noexcept {
        uint64_t h = 0xcbf29ce484222325ULL ^ (static_cast<uint64_t>(s.size()) * 0x9e3779b97f4a7c15ULL);
        for (unsigned char c : s) {
            h ^= static_cast<uint64_t>(c);
            h *= 0x100000001b3ULL;
        }
        // SplitMix64 finalizer for uniform leading-zero distribution
        h ^= h >> 30;
        h *= 0xbf58476d1ce4e5b9ULL;
        h ^= h >> 27;
        h *= 0x94d049bb133111ebULL;
        h ^= h >> 31;
        return h;
    }

    static bool is_valid(std::string_view blob) noexcept {
        return blob.size() == kSerializedSize &&
               std::memcmp(blob.data(), kMagic, 4) == 0;
    }

    static std::string create_empty() {
        std::string blob(kSerializedSize, '\0');
        std::memcpy(blob.data(), kMagic, 4);
        return blob;
    }

    static bool add(std::string& blob, std::string_view elem) noexcept {
        uint64_t h = hash64(elem);
        uint32_t idx = static_cast<uint32_t>(h >> (64U - kP));
        uint64_t rem = (h << kP) | (1ULL << (kP - 1U)); // sentinel bit prevents clz(0)
        uint8_t rho = static_cast<uint8_t>(__builtin_clzll(rem) + 1);
        uint8_t& reg = reinterpret_cast<uint8_t&>(blob[4 + idx]);
        if (rho > reg) {
            reg = rho;
            return true;
        }
        return false;
    }

    static uint64_t count(std::string_view blob) noexcept {
        if (!is_valid(blob)) return 0;
        const auto* regs = reinterpret_cast<const uint8_t*>(blob.data() + 4);
        double sum = 0.0;
        size_t zeros = 0;
        for (size_t i = 0; i < kM; ++i) {
            uint8_t r = regs[i];
            if (r == 0) ++zeros;
            sum += std::ldexp(1.0, -static_cast<int>(r));
        }
        static constexpr double kAlphaM = 0.7213 / (1.0 + 1.079 / static_cast<double>(kM));
        double est = kAlphaM * static_cast<double>(kM) * static_cast<double>(kM) / sum;
        if (est <= 2.5 * static_cast<double>(kM) && zeros > 0) {
            // LinearCounting for small cardinalities
            est = static_cast<double>(kM) * std::log(static_cast<double>(kM) / static_cast<double>(zeros));
        }
        return static_cast<uint64_t>(std::llround(est));
    }
};

// ============================================================================
// 2. Clean-Room AVX2 AI Vector Similarity Search (Cosine Similarity, Top-K)
// ============================================================================
class VectorStore {
public:
    static constexpr size_t kMaxDim = 4096;

    struct SearchHit {
        std::string id;
        float score = 0.0f;
    };

    bool vadd(std::string_view index_name,
              std::string_view item_id,
              const std::vector<float>& vec,
              bool& updated,
              std::string& err) {
        updated = false;
        if (vec.empty() || vec.size() > kMaxDim) {
            err = "ERR vector dimension must be between 1 and 4096";
            return false;
        }
        float norm_sq = dot_simd(vec.data(), vec.data(), vec.size());
        if (!std::isfinite(norm_sq)) {
            err = "ERR vector contains non-finite value";
            return false;
        }
        float inv_norm = (norm_sq > 0.0f) ? (1.0f / std::sqrt(norm_sq)) : 0.0f;
        std::vector<float> unit(vec.size());
        for (size_t i = 0; i < vec.size(); ++i) unit[i] = vec[i] * inv_norm;

        std::lock_guard<std::mutex> lk(mtx_);
        auto& idx = indices_[std::string(index_name)];
        if (idx.dim == 0) {
            idx.dim = vec.size();
        } else if (idx.dim != vec.size()) {
            err = "ERR vector dimension mismatch (expected " + std::to_string(idx.dim) + ")";
            return false;
        }
        std::string key(item_id);
        auto it = idx.items.find(key);
        updated = (it == idx.items.end());
        idx.items[std::move(key)] = std::move(unit);
        return true;
    }

    bool vdel(std::string_view index_name, std::string_view item_id) {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = indices_.find(std::string(index_name));
        if (it == indices_.end()) return false;
        bool erased = it->second.items.erase(std::string(item_id)) > 0;
        if (it->second.items.empty()) indices_.erase(it);
        return erased;
    }

    size_t vcard(std::string_view index_name) const {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = indices_.find(std::string(index_name));
        return (it != indices_.end()) ? it->second.items.size() : 0;
    }

    bool vsearch(std::string_view index_name,
                 const std::vector<float>& query,
                 size_t top_k,
                 std::vector<SearchHit>& out,
                 std::string& err) const {
        out.clear();
        if (query.empty() || query.size() > kMaxDim) {
            err = "ERR query vector dimension must be between 1 and 4096";
            return false;
        }
        if (top_k == 0) return true;

        float norm_sq = dot_simd(query.data(), query.data(), query.size());
        if (!std::isfinite(norm_sq)) {
            err = "ERR query vector contains non-finite value";
            return false;
        }
        float inv_norm = (norm_sq > 0.0f) ? (1.0f / std::sqrt(norm_sq)) : 0.0f;
        std::vector<float> q_unit(query.size());
        for (size_t i = 0; i < query.size(); ++i) q_unit[i] = query[i] * inv_norm;

        std::lock_guard<std::mutex> lk(mtx_);
        auto it = indices_.find(std::string(index_name));
        if (it == indices_.end()) return true;
        if (it->second.dim != query.size()) {
            err = "ERR query vector dimension mismatch (expected " + std::to_string(it->second.dim) + ")";
            return false;
        }

        out.reserve(it->second.items.size());
        for (const auto& [id, vec] : it->second.items) {
            float sim = dot_simd(q_unit.data(), vec.data(), q_unit.size());
            out.push_back(SearchHit{id, sim});
        }
        const size_t k = std::min(top_k, out.size());
        std::partial_sort(out.begin(), out.begin() + static_cast<ptrdiff_t>(k), out.end(),
                          [](const SearchHit& a, const SearchHit& b) {
                              if (a.score != b.score) return a.score > b.score;
                              return a.id < b.id;
                          });
        out.resize(k);
        return true;
    }

    void clear() {
        std::lock_guard<std::mutex> lk(mtx_);
        indices_.clear();
    }

    static float dot_simd(const float* a, const float* b, size_t n) noexcept {
        size_t i = 0;
        float sum = 0.0f;
#if OXNB_KV_HAS_AVX2
        __m256 acc = _mm256_setzero_ps();
        for (; i + 8 <= n; i += 8) {
            __m256 va = _mm256_loadu_ps(a + i);
            __m256 vb = _mm256_loadu_ps(b + i);
            acc = _mm256_add_ps(acc, _mm256_mul_ps(va, vb));
        }
        alignas(32) float tmp[8];
        _mm256_store_ps(tmp, acc);
        sum = (tmp[0] + tmp[1]) + (tmp[2] + tmp[3]) + (tmp[4] + tmp[5]) + (tmp[6] + tmp[7]);
#endif
        for (; i < n; ++i) sum += a[i] * b[i];
        return sum;
    }

private:
    struct Index {
        size_t dim = 0;
        std::unordered_map<std::string, std::vector<float>> items;
    };
    mutable std::mutex mtx_;
    std::unordered_map<std::string, Index> indices_;
};

} // namespace oxnb::kv
