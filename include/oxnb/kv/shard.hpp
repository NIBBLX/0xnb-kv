#pragma once

#include "oxnb/kv/common.hpp"
#include "oxnb/kv/slab_allocator.hpp"
#include "oxnb/kv/swiss_table.hpp"

#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <deque>
#include <fcntl.h>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>

namespace oxnb::kv {

struct HashData {
    std::unordered_map<std::string, std::string> fields;
    std::unordered_map<std::string, uint64_t> field_ttls_ms;
    size_t payload_bytes = 0;

    bool is_field_expired(const std::string& f, uint64_t ms_now) const noexcept {
        if (field_ttls_ms.empty()) return false;
        auto it = field_ttls_ms.find(f);
        return it != field_ttls_ms.end() && ms_now >= it->second;
    }

    void prune_expired(size_t& struct_bytes_ref, uint64_t ms_now) {
        if (field_ttls_ms.empty()) return;
        for (auto it = field_ttls_ms.begin(); it != field_ttls_ms.end(); ) {
            if (ms_now >= it->second) {
                auto fit = fields.find(it->first);
                if (fit != fields.end()) {
                    size_t sz = fit->first.size() + fit->second.size();
                    payload_bytes -= sz;
                    struct_bytes_ref -= (sz + 32);
                    fields.erase(fit);
                }
                it = field_ttls_ms.erase(it);
            } else {
                ++it;
            }
        }
    }
};

struct ListData {
    std::deque<std::string> items;
    size_t payload_bytes = 0;
};

struct SetData {
    std::unordered_set<std::string> members;
    size_t payload_bytes = 0;
};

struct ZSetData {
    std::unordered_map<std::string, double> scores;
    std::set<std::pair<double, std::string>> ordered;
    size_t payload_bytes = 0;
};

struct StreamId {
    uint64_t ms = 0;
    uint64_t seq = 0;
    bool operator==(const StreamId& o) const noexcept { return ms == o.ms && seq == o.seq; }
    bool operator<(const StreamId& o) const noexcept { return ms < o.ms || (ms == o.ms && seq < o.seq); }
    bool operator<=(const StreamId& o) const noexcept { return !(o < *this); }
    bool operator>(const StreamId& o) const noexcept { return o < *this; }
    bool operator>=(const StreamId& o) const noexcept { return !(*this < o); }
    std::string to_string() const { return std::to_string(ms) + "-" + std::to_string(seq); }
};

struct StreamEntry {
    StreamId id;
    std::vector<std::pair<std::string, std::string>> fields;
    size_t approx_payload() const noexcept {
        size_t b = 24;
        for (const auto& [k, v] : fields) b += k.size() + v.size() + 32;
        return b;
    }
};

struct StreamData {
    StreamId last_id{0, 0};
    std::vector<StreamEntry> entries;
    size_t payload_bytes = 0;
};

struct StructEntry {
    std::string key;
    std::variant<HashData, ListData, SetData, ZSetData, StreamData> data;
    size_t approx_bytes() const noexcept {
        size_t base = sizeof(StructEntry) + key.size();
        if (auto* h = std::get_if<HashData>(&data))   return base + h->payload_bytes + h->fields.size() * 32;
        if (auto* l = std::get_if<ListData>(&data))   return base + l->payload_bytes + l->items.size() * 24;
        if (auto* s = std::get_if<SetData>(&data))    return base + s->payload_bytes + s->members.size() * 24;
        if (auto* z = std::get_if<ZSetData>(&data))   return base + z->payload_bytes + z->scores.size() * 64;
        if (auto* st = std::get_if<StreamData>(&data)) return base + st->payload_bytes + st->entries.size() * 32;
        return base;
    }
};

enum class SetMode : uint8_t { Always = 0, NX = 1, XX = 2 };

struct SetOptions {
    SetMode mode = SetMode::Always;
    int64_t ttl_ms = -1; // -1 = no change/none, >0 = set ttl in ms, 0 = immediate expire (delete)
    bool keep_ttl = false;
    bool return_old = false;
};

struct SetResult {
    bool ok = false;
    std::optional<std::string> old_value;
};

struct ShardStats {
    uint64_t ops_get = 0;
    uint64_t ops_set = 0;
    uint64_t ops_del = 0;
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t expired_keys = 0;
    uint64_t evicted_keys = 0;
};

class Shard {
public:
    Shard() = default;
    ~Shard() { close_wal(); }

    Shard(const Shard&) = delete;
    Shard& operator=(const Shard&) = delete;
    Shard(Shard&& other) noexcept
        : table_(std::move(other.table_)),
          slab_(std::move(other.slab_)),
          structs_(std::move(other.structs_)),
          struct_free_ids_(std::move(other.struct_free_ids_)),
          subsec_ttls_(std::move(other.subsec_ttls_)),
          max_memory_bytes_(other.max_memory_bytes_),
          eviction_policy_(other.eviction_policy_),
          struct_bytes_(other.struct_bytes_),
          expire_cursor_(other.expire_cursor_),
          evict_cursor_(other.evict_cursor_),
          lfu_rng_(other.lfu_rng_),
          stats_(other.stats_),
          wal_fd_(other.wal_fd_),
          wal_path_(std::move(other.wal_path_)),
          wal_fsync_(other.wal_fsync_) {
        other.wal_fd_ = -1;
    }
    Shard& operator=(Shard&& other) noexcept {
        if (this != &other) {
            close_wal();
            table_ = std::move(other.table_);
            slab_ = std::move(other.slab_);
            structs_ = std::move(other.structs_);
            struct_free_ids_ = std::move(other.struct_free_ids_);
            subsec_ttls_ = std::move(other.subsec_ttls_);
            max_memory_bytes_ = other.max_memory_bytes_;
            eviction_policy_ = other.eviction_policy_;
            struct_bytes_ = other.struct_bytes_;
            expire_cursor_ = other.expire_cursor_;
            evict_cursor_ = other.evict_cursor_;
            lfu_rng_ = other.lfu_rng_;
            stats_ = other.stats_;
            wal_fd_ = other.wal_fd_;
            wal_path_ = std::move(other.wal_path_);
            wal_fsync_ = other.wal_fsync_;
            other.wal_fd_ = -1;
        }
        return *this;
    }

    void set_wal_fsync(bool enabled) noexcept { wal_fsync_ = enabled; }
    void set_wal_group_commit(bool enabled) noexcept { wal_group_commit_ = enabled; }
    void flush_wal_fsync() noexcept {
        if (wal_fd_ >= 0 && wal_dirty_) {
            ::fsync(wal_fd_);
            wal_dirty_ = false;
        }
    }
    void prefetch_key(std::string_view key) const noexcept {
        table_.prefetch(hash_sv(key));
    }

    void configure(size_t max_memory_bytes, EvictionPolicy policy) noexcept {
        max_memory_bytes_ = max_memory_bytes;
        eviction_policy_ = policy;
    }

    size_t key_count() const noexcept { return table_.size(); }
    size_t memory_bytes() const noexcept {
        return table_.table_bytes() + slab_.live_bytes() + struct_bytes_;
    }
    size_t arena_bytes() const noexcept {
        return table_.table_bytes() + slab_.allocated_bytes() + struct_bytes_;
    }
    const ShardStats& stats() const noexcept { return stats_; }

    // Flush all data (truncates WAL cleanly while keeping WAL active)
    void flush() noexcept {
        table_.clear();
        slab_.clear();
        structs_.clear();
        struct_free_ids_.clear();
        subsec_ttls_.clear();
        struct_bytes_ = 0;
        if (wal_fd_ >= 0 && !wal_path_.empty()) {
            close_wal();
            int tfd = ::open(wal_path_.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (tfd >= 0) {
                ::fsync(tfd);
                ::close(tfd);
            }
            wal_fd_ = ::open(wal_path_.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        }
    }

    // Active TTL cleanup (call periodically; samples up to `samples` slots)
    size_t active_expire_cycle(size_t samples = 20) noexcept {
        if (table_.empty()) return 0;
        size_t cap = table_.capacity();
        size_t removed = 0;
        uint32_t sec_now = wall_sec();
        uint64_t ms_now = wall_ms();
        for (size_t i = 0; i < samples && !table_.empty(); ++i) {
            expire_cursor_ = (expire_cursor_ + 1) & (cap - 1);
            if (!table_.is_slot_full(expire_cursor_)) continue;
            if (is_expired_slot(expire_cursor_, sec_now, ms_now)) {
                erase_slot(expire_cursor_);
                ++stats_.expired_keys;
                ++removed;
            }
        }
        return removed;
    }

    // ================= STRING COMMANDS =================

    std::optional<std::string_view> get_sv(std::string_view key) noexcept {
        ++stats_.ops_get;
        int64_t idx = find_live(key);
        if (idx < 0) {
            ++stats_.misses;
            return std::nullopt;
        }
        SlotEntry& s = table_.slot(static_cast<size_t>(idx));
        if (s.type != ValueType::String) {
            return std::nullopt;
        }
        touch_slot(s);
        ++stats_.hits;
        return string_val_sv(s);
    }

    // Returns false if WRONGTYPE
    bool get_string(std::string_view key, std::optional<std::string>& out, bool& wrong_type) {
        ++stats_.ops_get;
        wrong_type = false;
        int64_t idx = find_live(key);
        if (idx < 0) {
            ++stats_.misses;
            out.reset();
            return true;
        }
        SlotEntry& s = table_.slot(static_cast<size_t>(idx));
        if (s.type != ValueType::String) {
            wrong_type = true;
            return false;
        }
        touch_slot(s);
        ++stats_.hits;
        out = std::string(string_val_sv(s));
        return true;
    }

    // Zero-copy GET: writes RESP2/RESP3 bulk string directly from slab into `resp_out`.
    bool get_string_into_resp(std::string_view key, bool resp3, std::string& resp_out, bool& wrong_type) {
        ++stats_.ops_get;
        wrong_type = false;
        int64_t idx = find_live(key);
        if (idx < 0) {
            ++stats_.misses;
            if (resp3) resp_out.append("_\r\n");
            else       resp_out.append("$-1\r\n");
            return true;
        }
        SlotEntry& s = table_.slot(static_cast<size_t>(idx));
        if (s.type != ValueType::String) {
            wrong_type = true;
            return false;
        }
        touch_slot(s);
        ++stats_.hits;
        std::string_view sv = string_val_sv(s);
        resp_out.push_back('$');
        char buf[32];
        auto [p, ec] = std::to_chars(buf, buf + sizeof(buf), sv.size());
        (void)ec;
        resp_out.append(buf, static_cast<size_t>(p - buf));
        resp_out.append("\r\n");
        resp_out.append(sv);
        resp_out.append("\r\n");
        return true;
    }

    SetResult set_string(std::string_view key, std::string_view val, const SetOptions& opts = {}) {
        ++stats_.ops_set;
        SetResult res;

        int64_t existing = find_live(key);
        if (opts.mode == SetMode::NX && existing >= 0) {
            if (opts.return_old && table_.slot(static_cast<size_t>(existing)).type == ValueType::String) {
                res.old_value = std::string(string_val_sv(table_.slot(static_cast<size_t>(existing))));
            }
            res.ok = false;
            return res;
        }
        if (opts.mode == SetMode::XX && existing < 0) {
            res.ok = false;
            return res;
        }

        if (opts.return_old && existing >= 0 && table_.slot(static_cast<size_t>(existing)).type == ValueType::String) {
            res.old_value = std::string(string_val_sv(table_.slot(static_cast<size_t>(existing))));
        }

        // Evict if over maxmemory
        size_t est_needed = key.size() + val.size() + 32;
        if (!ensure_memory(est_needed)) {
            res.ok = false;
            return res;
        }

        uint32_t old_expire_sec = 0;
        uint64_t old_subsec_ms = 0;
        bool had_subsec = false;
        if (existing >= 0 && opts.keep_ttl) {
            const SlotEntry& es = table_.slot(static_cast<size_t>(existing));
            old_expire_sec = es.expire_at;
            auto it = subsec_ttls_.find(es.handle);
            if (it != subsec_ttls_.end()) {
                old_subsec_ms = it->second;
                had_subsec = true;
            }
        }

        // Prepare slot
        uint64_t h = hash_sv(key);
        auto get_k = [this](const SlotEntry& se) { return this->entry_key(se); };
        auto [slot_idx, is_new] = table_.prepare_insert(key, h, get_k);

        SlotEntry& slot = table_.slot(slot_idx);
        if (!is_new) {
            free_slot_payload(slot);
        }

        // Pack string into slab
        uint64_t handle = alloc_string_payload(key, val, slot.flags);
        slot.handle = handle;
        slot.type = ValueType::String;
        init_slot_evict(slot);

        if (opts.keep_ttl) {
            slot.expire_at = old_expire_sec;
            if (had_subsec) subsec_ttls_[handle] = old_subsec_ms;
        } else {
            apply_ttl_to_slot(slot, opts.ttl_ms);
        }

        if (wal_fd_ >= 0) {
            append_wal(1, key, val, slot.expire_at);
        }

        res.ok = true;
        return res;
    }

    bool del_key(std::string_view key) noexcept {
        ++stats_.ops_del;
        int64_t idx = find_live(key);
        if (idx < 0) return false;
        erase_slot(static_cast<size_t>(idx));
        if (wal_fd_ >= 0) append_wal(2, key, {}, 0);
        return true;
    }

    bool exists_key(std::string_view key) noexcept {
        return find_live(key) >= 0;
    }

    std::optional<ValueType> key_type(std::string_view key) noexcept {
        int64_t idx = find_live(key);
        if (idx < 0) return std::nullopt;
        return table_.slot(static_cast<size_t>(idx)).type;
    }

    bool expire_key(std::string_view key, int64_t ttl_ms) noexcept {
        int64_t idx = find_live(key);
        if (idx < 0) return false;
        if (ttl_ms <= 0) {
            erase_slot(static_cast<size_t>(idx));
            if (wal_fd_ >= 0) append_wal(2, key, {}, 0);
            return true;
        }
        SlotEntry& s = table_.slot(static_cast<size_t>(idx));
        apply_ttl_to_slot(s, ttl_ms);
        if (wal_fd_ >= 0) append_wal(3, key, {}, s.expire_at);
        return true;
    }

    bool persist_key(std::string_view key) noexcept {
        int64_t idx = find_live(key);
        if (idx < 0) return false;
        SlotEntry& s = table_.slot(static_cast<size_t>(idx));
        if (s.expire_at == 0 && subsec_ttls_.find(s.handle) == subsec_ttls_.end()) return false;
        s.expire_at = 0;
        subsec_ttls_.erase(s.handle);
        if (wal_fd_ >= 0) append_wal(4, key, {}, 0);
        return true;
    }

    // Returns -2 if key doesn't exist, -1 if persistent, >=0 TTL in ms
    int64_t pttl_key(std::string_view key) noexcept {
        int64_t idx = find_live(key);
        if (idx < 0) return -2;
        const SlotEntry& s = table_.slot(static_cast<size_t>(idx));
        if (s.expire_at == 0) return -1;
        auto it = subsec_ttls_.find(s.handle);
        if (it != subsec_ttls_.end()) {
            uint64_t now = wall_ms();
            return (it->second > now) ? static_cast<int64_t>(it->second - now) : 0;
        }
        uint64_t exp_ms = static_cast<uint64_t>(s.expire_at) * 1000ULL;
        uint64_t now = wall_ms();
        return (exp_ms > now) ? static_cast<int64_t>(exp_ms - now) : 0;
    }

    int64_t ttl_key(std::string_view key) noexcept {
        int64_t p = pttl_key(key);
        if (p < 0) return p;
        return (p + 500) / 1000;
    }

    bool incr_by(std::string_view key, int64_t delta, int64_t& new_val, bool& wrong_type, bool& not_integer) {
        wrong_type = false;
        not_integer = false;
        int64_t idx = find_live(key);
        int64_t cur = 0;
        bool keep_ttl = false;
        if (idx >= 0) {
            SlotEntry& s = table_.slot(static_cast<size_t>(idx));
            if (s.type != ValueType::String) {
                wrong_type = true;
                return false;
            }
            std::string_view sv = string_val_sv(s);
            auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), cur);
            if (ec != std::errc{} || ptr != sv.data() + sv.size()) {
                not_integer = true;
                return false;
            }
            keep_ttl = true;
        }
        // Check overflow safely
        if ((delta > 0 && cur > std::numeric_limits<int64_t>::max() - delta) ||
            (delta < 0 && cur < std::numeric_limits<int64_t>::min() - delta)) {
            not_integer = true;
            return false;
        }
        new_val = cur + delta;
        char buf[32];
        auto [p, ec] = std::to_chars(buf, buf + sizeof(buf), new_val);
        SetOptions opts;
        opts.keep_ttl = keep_ttl;
        auto res = set_string(key, std::string_view(buf, static_cast<size_t>(p - buf)), opts);
        return res.ok;
    }

    bool append_string(std::string_view key, std::string_view suffix, size_t& new_len, bool& wrong_type) {
        wrong_type = false;
        int64_t idx = find_live(key);
        if (idx < 0) {
            auto r = set_string(key, suffix);
            new_len = suffix.size();
            return r.ok;
        }
        SlotEntry& s = table_.slot(static_cast<size_t>(idx));
        if (s.type != ValueType::String) {
            wrong_type = true;
            return false;
        }
        std::string combined(string_val_sv(s));
        combined.append(suffix);
        new_len = combined.size();
        SetOptions opts;
        opts.keep_ttl = true;
        auto r = set_string(key, combined, opts);
        return r.ok;
    }

    // ================= HASH COMMANDS =================

    bool hset(std::string_view key, std::string_view field, std::string_view val, bool& created, bool& wrong_type) {
        wrong_type = false;
        created = false;
        HashData* hd = get_or_create_struct<HashData>(key, ValueType::Hash, wrong_type);
        if (!hd) return false;
        hd->prune_expired(struct_bytes_, wall_ms());
        hd->field_ttls_ms.erase(std::string(field));
        auto it = hd->fields.find(std::string(field));
        if (it == hd->fields.end()) {
            hd->fields.emplace(std::string(field), std::string(val));
            hd->payload_bytes += field.size() + val.size();
            struct_bytes_ += field.size() + val.size() + 32;
            created = true;
        } else {
            size_t old_sz = it->second.size();
            it->second.assign(val.data(), val.size());
            hd->payload_bytes = hd->payload_bytes - old_sz + val.size();
            struct_bytes_ = struct_bytes_ - old_sz + val.size();
        }
        if (wal_fd_ >= 0) {
            std::string enc;
            enc.resize(4 + field.size() + val.size());
            uint32_t flen = static_cast<uint32_t>(field.size());
            std::memcpy(enc.data(), &flen, 4);
            if (!field.empty()) std::memcpy(enc.data() + 4, field.data(), field.size());
            if (!val.empty()) std::memcpy(enc.data() + 4 + field.size(), val.data(), val.size());
            append_wal(5, key, enc, 0);
        }
        return true;
    }

    bool hget(std::string_view key, std::string_view field, std::optional<std::string>& out, bool& wrong_type) {
        wrong_type = false;
        out.reset();
        HashData* hd = find_struct<HashData>(key, ValueType::Hash, wrong_type);
        if (!hd) return !wrong_type;
        hd->prune_expired(struct_bytes_, wall_ms());
        if (hd->fields.empty()) { del_key(key); return true; }
        auto it = hd->fields.find(std::string(field));
        if (it != hd->fields.end()) out = it->second;
        return true;
    }

    bool hexists(std::string_view key, std::string_view field, bool& exists_out, bool& wrong_type) {
        wrong_type = false;
        exists_out = false;
        HashData* hd = find_struct<HashData>(key, ValueType::Hash, wrong_type);
        if (!hd) return !wrong_type;
        hd->prune_expired(struct_bytes_, wall_ms());
        if (hd->fields.empty()) { del_key(key); return true; }
        exists_out = hd->fields.find(std::string(field)) != hd->fields.end();
        return true;
    }

    bool hkeys_or_vals(std::string_view key, bool want_keys, std::vector<std::string>& out, bool& wrong_type) {
        wrong_type = false;
        out.clear();
        HashData* hd = find_struct<HashData>(key, ValueType::Hash, wrong_type);
        if (!hd) return !wrong_type;
        hd->prune_expired(struct_bytes_, wall_ms());
        if (hd->fields.empty()) { del_key(key); return true; }
        out.reserve(hd->fields.size());
        for (const auto& [fk, fv] : hd->fields) out.push_back(want_keys ? fk : fv);
        return true;
    }

    bool hincrby(std::string_view key, std::string_view field, int64_t delta, int64_t& new_val, bool& wrong_type, bool& not_int) {
        wrong_type = false;
        not_int = false;
        HashData* hd = get_or_create_struct<HashData>(key, ValueType::Hash, wrong_type);
        if (!hd) return false;
        hd->prune_expired(struct_bytes_, wall_ms());
        std::string f(field);
        int64_t cur = 0;
        auto it = hd->fields.find(f);
        if (it != hd->fields.end()) {
            auto [p, ec] = std::from_chars(it->second.data(), it->second.data() + it->second.size(), cur);
            if (ec != std::errc{} || p != it->second.data() + it->second.size()) {
                not_int = true;
                return false;
            }
        }
        if ((delta > 0 && cur > std::numeric_limits<int64_t>::max() - delta) ||
            (delta < 0 && cur < std::numeric_limits<int64_t>::min() - delta)) {
            not_int = true;
            return false;
        }
        new_val = cur + delta;
        char buf[32];
        auto [p, ec] = std::to_chars(buf, buf + sizeof(buf), new_val);
        bool cr = false;
        return hset(key, field, std::string_view(buf, static_cast<size_t>(p - buf)), cr, wrong_type);
    }

    bool hexpire_fields(std::string_view key, const std::vector<std::string_view>& fields_in,
                        int64_t ttl_ms, bool persist, std::vector<int64_t>& results, bool& wrong_type) {
        wrong_type = false;
        results.assign(fields_in.size(), -2);
        HashData* hd = find_struct<HashData>(key, ValueType::Hash, wrong_type);
        if (!hd) return !wrong_type;
        uint64_t ms_now = wall_ms();
        hd->prune_expired(struct_bytes_, ms_now);
        if (hd->fields.empty()) { del_key(key); return true; }

        for (size_t i = 0; i < fields_in.size(); ++i) {
            std::string f(fields_in[i]);
            auto fit = hd->fields.find(f);
            if (fit == hd->fields.end()) {
                results[i] = -2;
                continue;
            }
            if (persist) {
                auto tit = hd->field_ttls_ms.find(f);
                if (tit == hd->field_ttls_ms.end()) {
                    results[i] = -1;
                } else {
                    hd->field_ttls_ms.erase(tit);
                    results[i] = 1;
                    if (wal_fd_ >= 0) {
                        std::string enc(8 + f.size(), '\0');
                        uint64_t zero = 0;
                        std::memcpy(enc.data(), &zero, 8);
                        std::memcpy(enc.data() + 8, f.data(), f.size());
                        append_wal(7, key, enc, 0);
                    }
                }
            } else if (ttl_ms <= 0) {
                size_t sz = fit->first.size() + fit->second.size();
                hd->payload_bytes -= sz;
                struct_bytes_ -= (sz + 32);
                hd->fields.erase(fit);
                hd->field_ttls_ms.erase(f);
                results[i] = 2;
                if (wal_fd_ >= 0) append_wal(6, key, f, 0);
            } else {
                uint64_t abs_ms = ms_now + static_cast<uint64_t>(ttl_ms);
                hd->field_ttls_ms[f] = abs_ms;
                results[i] = 1;
                if (wal_fd_ >= 0) {
                    std::string enc(8 + f.size(), '\0');
                    std::memcpy(enc.data(), &abs_ms, 8);
                    std::memcpy(enc.data() + 8, f.data(), f.size());
                    append_wal(7, key, enc, 0);
                }
            }
        }
        if (hd->fields.empty()) del_key(key);
        return true;
    }

    bool httl_fields(std::string_view key, const std::vector<std::string_view>& fields_in,
                     bool in_ms, std::vector<int64_t>& results, bool& wrong_type) {
        wrong_type = false;
        results.assign(fields_in.size(), -2);
        HashData* hd = find_struct<HashData>(key, ValueType::Hash, wrong_type);
        if (!hd) return !wrong_type;
        uint64_t ms_now = wall_ms();
        hd->prune_expired(struct_bytes_, ms_now);
        if (hd->fields.empty()) { del_key(key); return true; }

        for (size_t i = 0; i < fields_in.size(); ++i) {
            std::string f(fields_in[i]);
            if (hd->fields.find(f) == hd->fields.end()) {
                results[i] = -2;
                continue;
            }
            auto tit = hd->field_ttls_ms.find(f);
            if (tit == hd->field_ttls_ms.end()) {
                results[i] = -1;
            } else {
                int64_t rem = (tit->second > ms_now) ? static_cast<int64_t>(tit->second - ms_now) : 0;
                results[i] = in_ms ? rem : ((rem + 500) / 1000);
            }
        }
        return true;
    }

    bool hdel(std::string_view key, std::string_view field, bool& deleted, bool& wrong_type) {
        wrong_type = false;
        deleted = false;
        HashData* hd = find_struct<HashData>(key, ValueType::Hash, wrong_type);
        if (!hd) return !wrong_type;
        hd->prune_expired(struct_bytes_, wall_ms());
        if (hd->fields.empty()) { del_key(key); return true; }
        std::string f(field);
        auto it = hd->fields.find(f);
        if (it != hd->fields.end()) {
            size_t sz = it->first.size() + it->second.size();
            hd->payload_bytes -= sz;
            struct_bytes_ -= (sz + 32);
            hd->field_ttls_ms.erase(f);
            hd->fields.erase(it);
            deleted = true;
            if (wal_fd_ >= 0) append_wal(6, key, field, 0);
            if (hd->fields.empty()) del_key(key);
        }
        return true;
    }

    bool hgetall(std::string_view key, std::vector<std::pair<std::string, std::string>>& out, bool& wrong_type) {
        wrong_type = false;
        out.clear();
        HashData* hd = find_struct<HashData>(key, ValueType::Hash, wrong_type);
        if (!hd) return !wrong_type;
        hd->prune_expired(struct_bytes_, wall_ms());
        if (hd->fields.empty()) { del_key(key); return true; }
        out.reserve(hd->fields.size());
        for (const auto& [k, v] : hd->fields) out.emplace_back(k, v);
        return true;
    }

    bool hlen(std::string_view key, size_t& out_len, bool& wrong_type) {
        wrong_type = false;
        out_len = 0;
        HashData* hd = find_struct<HashData>(key, ValueType::Hash, wrong_type);
        if (!hd) return !wrong_type;
        hd->prune_expired(struct_bytes_, wall_ms());
        if (hd->fields.empty()) { del_key(key); return true; }
        out_len = hd->fields.size();
        return true;
    }

    // ================= LIST COMMANDS =================

    bool lpush_rpush(std::string_view key, std::string_view val, bool left, size_t& new_len, bool& wrong_type) {
        wrong_type = false;
        ListData* ld = get_or_create_struct<ListData>(key, ValueType::List, wrong_type);
        if (!ld) return false;
        if (left) ld->items.emplace_front(val);
        else      ld->items.emplace_back(val);
        ld->payload_bytes += val.size();
        struct_bytes_ += val.size() + 24;
        new_len = ld->items.size();
        if (wal_fd_ >= 0) append_wal(left ? 8 : 9, key, val, 0);
        return true;
    }

    bool lpop_rpop(std::string_view key, bool left, std::optional<std::string>& out, bool& wrong_type) {
        wrong_type = false;
        out.reset();
        ListData* ld = find_struct<ListData>(key, ValueType::List, wrong_type);
        if (!ld) return !wrong_type;
        if (ld->items.empty()) return true;
        if (left) {
            out = std::move(ld->items.front());
            ld->items.pop_front();
        } else {
            out = std::move(ld->items.back());
            ld->items.pop_back();
        }
        ld->payload_bytes -= out->size();
        struct_bytes_ -= (out->size() + 24);
        if (wal_fd_ >= 0) append_wal(left ? 10 : 11, key, {}, 0);
        if (ld->items.empty()) del_key(key);
        return true;
    }

    bool lrange(std::string_view key, int64_t start, int64_t stop, std::vector<std::string>& out, bool& wrong_type) {
        wrong_type = false;
        out.clear();
        ListData* ld = find_struct<ListData>(key, ValueType::List, wrong_type);
        if (!ld) return !wrong_type;
        int64_t n = static_cast<int64_t>(ld->items.size());
        if (n == 0) return true;
        if (start < 0) start = n + start;
        if (stop < 0)  stop = n + stop;
        if (start < 0) start = 0;
        if (stop >= n) stop = n - 1;
        if (start > stop || start >= n) return true;
        for (int64_t i = start; i <= stop; ++i) {
            out.push_back(ld->items[static_cast<size_t>(i)]);
        }
        return true;
    }

    bool lindex(std::string_view key, int64_t index, std::optional<std::string>& out, bool& wrong_type) {
        wrong_type = false;
        out.reset();
        ListData* ld = find_struct<ListData>(key, ValueType::List, wrong_type);
        if (!ld) return !wrong_type;
        int64_t n = static_cast<int64_t>(ld->items.size());
        if (index < 0) index = n + index;
        if (index >= 0 && index < n) out = ld->items[static_cast<size_t>(index)];
        return true;
    }

    bool llen(std::string_view key, size_t& out_len, bool& wrong_type) {
        wrong_type = false;
        out_len = 0;
        ListData* ld = find_struct<ListData>(key, ValueType::List, wrong_type);
        if (!ld) return !wrong_type;
        out_len = ld->items.size();
        return true;
    }

    // ================= SET COMMANDS =================

    bool sadd(std::string_view key, std::string_view member, bool& added, bool& wrong_type) {
        wrong_type = false;
        added = false;
        SetData* sd = get_or_create_struct<SetData>(key, ValueType::Set, wrong_type);
        if (!sd) return false;
        auto [it, ins] = sd->members.emplace(member);
        if (ins) {
            sd->payload_bytes += member.size();
            struct_bytes_ += member.size() + 24;
            added = true;
            if (wal_fd_ >= 0) append_wal(12, key, member, 0);
        }
        return true;
    }

    bool srem(std::string_view key, std::string_view member, bool& removed, bool& wrong_type) {
        wrong_type = false;
        removed = false;
        SetData* sd = find_struct<SetData>(key, ValueType::Set, wrong_type);
        if (!sd) return !wrong_type;
        auto it = sd->members.find(std::string(member));
        if (it != sd->members.end()) {
            sd->payload_bytes -= it->size();
            struct_bytes_ -= (it->size() + 24);
            sd->members.erase(it);
            removed = true;
            if (wal_fd_ >= 0) append_wal(13, key, member, 0);
            if (sd->members.empty()) del_key(key);
        }
        return true;
    }

    bool sismember(std::string_view key, std::string_view member, bool& is_mem, bool& wrong_type) {
        wrong_type = false;
        is_mem = false;
        SetData* sd = find_struct<SetData>(key, ValueType::Set, wrong_type);
        if (!sd) return !wrong_type;
        is_mem = sd->members.find(std::string(member)) != sd->members.end();
        return true;
    }

    bool smembers(std::string_view key, std::vector<std::string>& out, bool& wrong_type) {
        wrong_type = false;
        out.clear();
        SetData* sd = find_struct<SetData>(key, ValueType::Set, wrong_type);
        if (!sd) return !wrong_type;
        out.assign(sd->members.begin(), sd->members.end());
        return true;
    }

    bool scard(std::string_view key, size_t& out_len, bool& wrong_type) {
        wrong_type = false;
        out_len = 0;
        SetData* sd = find_struct<SetData>(key, ValueType::Set, wrong_type);
        if (!sd) return !wrong_type;
        out_len = sd->members.size();
        return true;
    }

    // ================= ZSET COMMANDS =================

    bool zadd(std::string_view key, double score, std::string_view member, bool& added, bool& wrong_type) {
        wrong_type = false;
        added = false;
        if (std::isnan(score)) return false;
        ZSetData* zd = get_or_create_struct<ZSetData>(key, ValueType::ZSet, wrong_type);
        if (!zd) return false;
        std::string m(member);
        auto it = zd->scores.find(m);
        if (it == zd->scores.end()) {
            zd->scores.emplace(m, score);
            zd->ordered.emplace(score, m);
            zd->payload_bytes += m.size();
            struct_bytes_ += m.size() + 64;
            added = true;
        } else {
            if (it->second != score) {
                zd->ordered.erase({it->second, m});
                it->second = score;
                zd->ordered.emplace(score, m);
            }
        }
        if (wal_fd_ >= 0) {
            std::string enc(sizeof(double) + m.size(), '\0');
            std::memcpy(enc.data(), &score, sizeof(double));
            if (!m.empty()) std::memcpy(enc.data() + sizeof(double), m.data(), m.size());
            append_wal(14, key, enc, 0);
        }
        return true;
    }

    bool zrem(std::string_view key, std::string_view member, bool& removed, bool& wrong_type) {
        wrong_type = false;
        removed = false;
        ZSetData* zd = find_struct<ZSetData>(key, ValueType::ZSet, wrong_type);
        if (!zd) return !wrong_type;
        std::string m(member);
        auto it = zd->scores.find(m);
        if (it != zd->scores.end()) {
            zd->ordered.erase({it->second, m});
            zd->payload_bytes -= m.size();
            struct_bytes_ -= (m.size() + 64);
            zd->scores.erase(it);
            removed = true;
            if (wal_fd_ >= 0) append_wal(15, key, member, 0);
            if (zd->scores.empty()) del_key(key);
        }
        return true;
    }

    bool zscore(std::string_view key, std::string_view member, std::optional<double>& out, bool& wrong_type) {
        wrong_type = false;
        out.reset();
        ZSetData* zd = find_struct<ZSetData>(key, ValueType::ZSet, wrong_type);
        if (!zd) return !wrong_type;
        auto it = zd->scores.find(std::string(member));
        if (it != zd->scores.end()) out = it->second;
        return true;
    }

    bool zrange(std::string_view key, int64_t start, int64_t stop, bool rev, bool with_scores,
                std::vector<std::pair<std::string, double>>& out, bool& wrong_type) {
        (void)with_scores;
        wrong_type = false;
        out.clear();
        ZSetData* zd = find_struct<ZSetData>(key, ValueType::ZSet, wrong_type);
        if (!zd) return !wrong_type;
        int64_t n = static_cast<int64_t>(zd->ordered.size());
        if (n == 0) return true;
        if (start < 0) start = n + start;
        if (stop < 0)  stop = n + stop;
        if (start < 0) start = 0;
        if (stop >= n) stop = n - 1;
        if (start > stop || start >= n) return true;

        int64_t pos = 0;
        if (!rev) {
            for (const auto& [sc, mem] : zd->ordered) {
                if (pos > stop) break;
                if (pos >= start) out.emplace_back(mem, sc);
                ++pos;
            }
        } else {
            for (auto it = zd->ordered.rbegin(); it != zd->ordered.rend(); ++it) {
                if (pos > stop) break;
                if (pos >= start) out.emplace_back(it->second, it->first);
                ++pos;
            }
        }
        return true;
    }

    bool zincrby(std::string_view key, double delta, std::string_view member, double& new_score, bool& wrong_type) {
        wrong_type = false;
        if (std::isnan(delta)) return false;
        ZSetData* zd = get_or_create_struct<ZSetData>(key, ValueType::ZSet, wrong_type);
        if (!zd) return false;
        std::string m(member);
        auto it = zd->scores.find(m);
        double cur = (it != zd->scores.end()) ? it->second : 0.0;
        new_score = cur + delta;
        if (!std::isfinite(new_score)) return false;
        bool added = false;
        return zadd(key, new_score, member, added, wrong_type);
    }

    bool zrank(std::string_view key, std::string_view member, bool rev, std::optional<int64_t>& out_rank, bool& wrong_type) {
        wrong_type = false;
        out_rank.reset();
        ZSetData* zd = find_struct<ZSetData>(key, ValueType::ZSet, wrong_type);
        if (!zd) return !wrong_type;
        std::string m(member);
        auto it = zd->scores.find(m);
        if (it == zd->scores.end()) return true;
        int64_t pos = 0;
        if (!rev) {
            for (const auto& [sc, mem] : zd->ordered) {
                if (mem == m) { out_rank = pos; break; }
                ++pos;
            }
        } else {
            for (auto rit = zd->ordered.rbegin(); rit != zd->ordered.rend(); ++rit) {
                if (rit->second == m) { out_rank = pos; break; }
                ++pos;
            }
        }
        return true;
    }

    bool zcard(std::string_view key, size_t& out_len, bool& wrong_type) {
        wrong_type = false;
        out_len = 0;
        ZSetData* zd = find_struct<ZSetData>(key, ValueType::ZSet, wrong_type);
        if (!zd) return !wrong_type;
        out_len = zd->scores.size();
        return true;
    }

    // ================= SCAN =================

    std::pair<size_t, std::vector<std::string>> scan(size_t cursor, size_t count = 10) {
        std::vector<std::string> keys;
        size_t cap = table_.capacity();
        if (cursor >= cap || table_.empty()) return {0, keys};
        uint32_t sec_now = wall_sec();
        uint64_t ms_now = wall_ms();
        size_t steps = 0;
        size_t max_steps = std::max<size_t>(count * 2, 32);
        while (cursor < cap && steps < max_steps && keys.size() < count) {
            if (table_.is_slot_full(cursor)) {
                if (!is_expired_slot(cursor, sec_now, ms_now)) {
                    keys.emplace_back(entry_key(table_.slot(cursor)));
                }
            }
            ++cursor;
            ++steps;
        }
        if (cursor >= cap) cursor = 0;
        return {cursor, keys};
    }

    // ================= STREAM COMMANDS (XADD/XLEN/XRANGE/XREAD/XDEL) =================

    static bool parse_stream_id(std::string_view s, StreamId& out, bool max_default_seq = false) noexcept {
        if (s.empty()) return false;
        size_t dash = s.find('-');
        if (dash == std::string_view::npos) {
            uint64_t ms = 0;
            auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), ms);
            if (ec != std::errc{} || p != s.data() + s.size()) return false;
            out.ms = ms;
            out.seq = max_default_seq ? UINT64_MAX : 0ULL;
            return true;
        }
        uint64_t ms = 0, seq = 0;
        auto [p1, ec1] = std::from_chars(s.data(), s.data() + dash, ms);
        auto [p2, ec2] = std::from_chars(s.data() + dash + 1, s.data() + s.size(), seq);
        if (ec1 != std::errc{} || p1 != s.data() + dash || ec2 != std::errc{} || p2 != s.data() + s.size()) return false;
        out.ms = ms;
        out.seq = seq;
        return true;
    }

    bool xadd(std::string_view key, std::string_view id_str,
              const std::vector<std::pair<std::string_view, std::string_view>>& fields,
              StreamId& out_id, bool& wrong_type, std::string& err_msg) {
        wrong_type = false;
        StreamData* sd = get_or_create_struct<StreamData>(key, ValueType::Stream, wrong_type);
        if (!sd) { if (!wrong_type) err_msg = "OOM maxmemory reached"; return false; }

        StreamId id{};
        if (id_str == "*") {
            uint64_t now = wall_ms();
            if (now > sd->last_id.ms) { id.ms = now; id.seq = 0; }
            else { id.ms = sd->last_id.ms; id.seq = sd->last_id.seq + 1; }
        } else {
            if (!parse_stream_id(id_str, id, false)) {
                err_msg = "ERR Invalid stream ID specified as stream command argument";
                return false;
            }
            if (id.ms == 0 && id.seq == 0) {
                err_msg = "ERR The ID specified in XADD must be greater than 0-0";
                return false;
            }
            if (!sd->entries.empty() && id <= sd->last_id) {
                err_msg = "ERR The ID specified in XADD is equal or smaller than the target stream top item";
                return false;
            }
        }

        StreamEntry ent;
        ent.id = id;
        ent.fields.reserve(fields.size());
        for (const auto& [fk, fv] : fields) ent.fields.emplace_back(std::string(fk), std::string(fv));
        size_t sz = ent.approx_payload();
        sd->last_id = id;
        sd->payload_bytes += sz;
        struct_bytes_ += sz + 32;
        sd->entries.push_back(std::move(ent));
        out_id = id;

        if (wal_fd_ >= 0) {
            std::string enc;
            enc.reserve(20 + sz);
            auto app_raw = [&](const void* p, size_t n) {
                enc.append(reinterpret_cast<const char*>(p), n);
            };
            uint32_t nf = static_cast<uint32_t>(fields.size());
            app_raw(&id.ms, 8);
            app_raw(&id.seq, 8);
            app_raw(&nf, 4);
            for (const auto& [fk, fv] : fields) {
                uint32_t fl = static_cast<uint32_t>(fk.size());
                uint32_t vl = static_cast<uint32_t>(fv.size());
                app_raw(&fl, 4); app_raw(fk.data(), fl);
                app_raw(&vl, 4); app_raw(fv.data(), vl);
            }
            append_wal(16, key, enc, 0);
        }
        return true;
    }

    bool xlen(std::string_view key, size_t& out_len, bool& wrong_type) {
        wrong_type = false;
        out_len = 0;
        StreamData* sd = find_struct<StreamData>(key, ValueType::Stream, wrong_type);
        if (!sd) return !wrong_type;
        out_len = sd->entries.size();
        return true;
    }

    bool xrange(std::string_view key, StreamId start, StreamId end, bool rev, size_t count,
                std::vector<StreamEntry>& out, bool& wrong_type) {
        wrong_type = false;
        out.clear();
        StreamData* sd = find_struct<StreamData>(key, ValueType::Stream, wrong_type);
        if (!sd) return !wrong_type;
        if (!rev) {
            for (const auto& e : sd->entries) {
                if (e.id < start) continue;
                if (e.id > end) break;
                out.push_back(e);
                if (count > 0 && out.size() >= count) break;
            }
        } else {
            for (auto it = sd->entries.rbegin(); it != sd->entries.rend(); ++it) {
                if (it->id > start) continue;
                if (it->id < end) break;
                out.push_back(*it);
                if (count > 0 && out.size() >= count) break;
            }
        }
        return true;
    }

    bool xread_after(std::string_view key, StreamId after_id, size_t count,
                     std::vector<StreamEntry>& out, bool& wrong_type) {
        wrong_type = false;
        out.clear();
        StreamData* sd = find_struct<StreamData>(key, ValueType::Stream, wrong_type);
        if (!sd) return !wrong_type;
        for (const auto& e : sd->entries) {
            if (e.id > after_id) {
                out.push_back(e);
                if (count > 0 && out.size() >= count) break;
            }
        }
        return true;
    }

    bool xdel(std::string_view key, StreamId id, bool& deleted, bool& wrong_type) {
        wrong_type = false;
        deleted = false;
        StreamData* sd = find_struct<StreamData>(key, ValueType::Stream, wrong_type);
        if (!sd) return !wrong_type;
        for (auto it = sd->entries.begin(); it != sd->entries.end(); ++it) {
            if (it->id == id) {
                size_t sz = it->approx_payload();
                sd->payload_bytes -= sz;
                struct_bytes_ -= (sz + 32);
                sd->entries.erase(it);
                deleted = true;
                if (wal_fd_ >= 0) {
                    char enc[16];
                    std::memcpy(enc, &id.ms, 8);
                    std::memcpy(enc + 8, &id.seq, 8);
                    append_wal(17, key, std::string_view(enc, 16), 0);
                }
                break;
            }
        }
        return true;
    }

    // ================= PERSISTENCE (Fork-less Atomic Snapshot + CRC32 WAL) =================

    bool enable_wal(const std::string& wal_path, bool fsync_every_write = false) {
        close_wal();
        wal_path_ = wal_path;
        wal_fsync_ = fsync_every_write;
        // Replay existing WAL first if present and truncate any torn/corrupt tail
        if (::access(wal_path.c_str(), F_OK) == 0) {
            size_t valid_offset = 0;
            size_t file_size = 0;
            replay_wal(wal_path, valid_offset, file_size);
            if (valid_offset < file_size) {
                int tfd = ::open(wal_path.c_str(), O_WRONLY);
                if (tfd >= 0) {
                    if (::ftruncate(tfd, static_cast<off_t>(valid_offset)) == 0) {
                        ::fsync(tfd);
                    }
                    ::close(tfd);
                }
            }
        }
        wal_fd_ = ::open(wal_path.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        return wal_fd_ >= 0;
    }

    void close_wal() noexcept {
        if (wal_fd_ >= 0) {
            ::fsync(wal_fd_);
            ::close(wal_fd_);
            wal_fd_ = -1;
        }
    }

    bool save_snapshot(const std::string& path) {
        std::string tmp = path;
        tmp.push_back('.');
        tmp += std::to_string(::getpid());
        tmp += ".tmp";

        int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return false;

        std::vector<uint8_t> buf;
        buf.reserve(4096);
        auto append_raw = [&](const void* p, size_t n) {
            const uint8_t* b = static_cast<const uint8_t*>(p);
            buf.insert(buf.end(), b, b + n);
        };
        auto append_u8  = [&](uint8_t v)  { buf.push_back(v); };
        auto append_u32 = [&](uint32_t v) { append_raw(&v, 4); };
        auto append_u64 = [&](uint64_t v) { append_raw(&v, 8); };
        auto append_str = [&](std::string_view s) {
            append_u32(static_cast<uint32_t>(s.size()));
            append_raw(s.data(), s.size());
        };

        // Header: 8-byte magic + 4-byte version (2 = includes hash field TTLs) + 8-byte placeholder count
        append_raw("OXNBKV01", 8);
        append_u32(2U);
        size_t count_pos = buf.size();
        append_u64(0ULL);

        uint64_t live_cnt = 0;
        uint32_t sec_now = wall_sec();
        uint64_t ms_now = wall_ms();
        for (size_t i = 0; i < table_.capacity(); ++i) {
            if (!table_.is_slot_full(i)) continue;
            if (is_expired_slot(i, sec_now, ms_now)) continue;
            const SlotEntry& s = table_.slot(i);
            append_u8(static_cast<uint8_t>(s.type));
            append_u32(s.expire_at);
            std::string_view k = entry_key(s);
            append_str(k);

            if (s.type == ValueType::String) {
                append_str(string_val_sv(s));
            } else {
                const StructEntry* se = structs_[SlabAllocator::handle_slot(s.handle)].get();
                if (auto* hd = std::get_if<HashData>(&se->data)) {
                    uint32_t live_fields = 0;
                    for (const auto& [fk, fv] : hd->fields) {
                        auto tit = hd->field_ttls_ms.find(fk);
                        if (tit != hd->field_ttls_ms.end() && tit->second <= ms_now) continue;
                        ++live_fields;
                    }
                    append_u32(live_fields);
                    for (const auto& [fk, fv] : hd->fields) {
                        uint64_t fexp = 0;
                        auto tit = hd->field_ttls_ms.find(fk);
                        if (tit != hd->field_ttls_ms.end()) {
                            if (tit->second <= ms_now) continue;
                            fexp = tit->second;
                        }
                        append_str(fk);
                        append_str(fv);
                        append_u64(fexp);
                    }
                } else if (auto* ld = std::get_if<ListData>(&se->data)) {
                    append_u32(static_cast<uint32_t>(ld->items.size()));
                    for (const auto& item : ld->items) append_str(item);
                } else if (auto* sd = std::get_if<SetData>(&se->data)) {
                    append_u32(static_cast<uint32_t>(sd->members.size()));
                    for (const auto& mem : sd->members) append_str(mem);
                } else if (auto* zd = std::get_if<ZSetData>(&se->data)) {
                    append_u32(static_cast<uint32_t>(zd->scores.size()));
                    for (const auto& [mem, sc] : zd->scores) {
                        append_str(mem);
                        append_raw(&sc, sizeof(double));
                    }
                } else if (auto* std = std::get_if<StreamData>(&se->data)) {
                    append_u64(std->last_id.ms);
                    append_u64(std->last_id.seq);
                    append_u32(static_cast<uint32_t>(std->entries.size()));
                    for (const auto& e : std->entries) {
                        append_u64(e.id.ms);
                        append_u64(e.id.seq);
                        append_u32(static_cast<uint32_t>(e.fields.size()));
                        for (const auto& [fk, fv] : e.fields) {
                            append_str(fk);
                            append_str(fv);
                        }
                    }
                }
            }
            ++live_cnt;
        }

        std::memcpy(buf.data() + count_pos, &live_cnt, 8);
        uint32_t crc = crc32_ieee(buf.data(), buf.size());
        append_u32(crc);

        size_t written = 0;
        while (written < buf.size()) {
            ssize_t w = ::write(fd, buf.data() + written, buf.size() - written);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                ::close(fd);
                ::unlink(tmp.c_str());
                return false;
            }
            written += static_cast<size_t>(w);
        }
        ::fsync(fd);
        ::close(fd);

        if (::rename(tmp.c_str(), path.c_str()) != 0) {
            ::unlink(tmp.c_str());
            return false;
        }
        fsync_parent_dir(path);
        // Truncate WAL cleanly after atomic snapshot
        if (wal_fd_ >= 0 && !wal_path_.empty()) {
            close_wal();
            int tfd = ::open(wal_path_.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (tfd >= 0) { ::fsync(tfd); ::close(tfd); }
            wal_fd_ = ::open(wal_path_.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        }
        return true;
    }

    bool load_snapshot(const std::string& path) {
        int fd = ::open(path.c_str(), O_RDONLY);
        if (fd < 0) return false;
        std::vector<uint8_t> buf;
        uint8_t chunk[65536];
        while (true) {
            ssize_t r = ::read(fd, chunk, sizeof(chunk));
            if (r < 0) {
                if (errno == EINTR) continue;
                ::close(fd);
                return false;
            }
            if (r == 0) break;
            buf.insert(buf.end(), chunk, chunk + r);
        }
        ::close(fd);

        if (buf.size() < 24) return false; // 8 magic + 4 ver + 8 count + 4 crc
        if (std::memcmp(buf.data(), "OXNBKV01", 8) != 0) return false;
        uint32_t ver = 0;
        std::memcpy(&ver, buf.data() + 8, 4);
        if (ver != 1U && ver != 2U) return false;

        uint32_t expected_crc = 0;
        std::memcpy(&expected_crc, buf.data() + buf.size() - 4, 4);
        uint32_t actual_crc = crc32_ieee(buf.data(), buf.size() - 4);
        if (expected_crc != actual_crc) return false;

        // Parse into a temporary Shard for strong exception/corruption safety
        Shard tmp;
        tmp.configure(max_memory_bytes_, eviction_policy_);
        size_t pos = 12;
        size_t end = buf.size() - 4;
        auto read_raw = [&](void* dst, size_t n) -> bool {
            if (pos + n > end) return false;
            std::memcpy(dst, buf.data() + pos, n);
            pos += n;
            return true;
        };
        auto read_str = [&](std::string& out) -> bool {
            uint32_t len = 0;
            if (!read_raw(&len, 4)) return false;
            if (pos + len > end) return false;
            out.assign(reinterpret_cast<const char*>(buf.data() + pos), len);
            pos += len;
            return true;
        };

        uint64_t count = 0;
        if (!read_raw(&count, 8)) return false;
        uint32_t sec_now = wall_sec();
        uint64_t ms_now = wall_ms();

        for (uint64_t i = 0; i < count; ++i) {
            uint8_t t_raw = 0;
            uint32_t exp_sec = 0;
            std::string key;
            if (!read_raw(&t_raw, 1) || !read_raw(&exp_sec, 4) || !read_str(key)) return false;
            bool expired = (exp_sec != 0 && exp_sec <= sec_now);
            ValueType vt = static_cast<ValueType>(t_raw);

            if (vt == ValueType::String) {
                std::string val;
                if (!read_str(val)) return false;
                if (!expired) {
                    SetOptions opts;
                    if (exp_sec > 0) opts.ttl_ms = static_cast<int64_t>(exp_sec - sec_now) * 1000LL;
                    tmp.set_string(key, val, opts);
                }
            } else if (vt == ValueType::Hash) {
                uint32_t n = 0;
                if (!read_raw(&n, 4)) return false;
                for (uint32_t j = 0; j < n; ++j) {
                    std::string fk, fv;
                    if (!read_str(fk) || !read_str(fv)) return false;
                    uint64_t fexp_ms = 0;
                    if (ver >= 2U) {
                        if (!read_raw(&fexp_ms, 8)) return false;
                    }
                    if (!expired && (fexp_ms == 0 || fexp_ms > ms_now)) {
                        bool c = false, wt = false;
                        tmp.hset(key, fk, fv, c, wt);
                        if (fexp_ms > ms_now) {
                            std::vector<std::string_view> fv_list{fk};
                            std::vector<int64_t> fres;
                            bool fwt = false;
                            tmp.hexpire_fields(key, fv_list, static_cast<int64_t>(fexp_ms - ms_now), false, fres, fwt);
                        }
                    }
                }
                if (!expired && exp_sec > 0) tmp.expire_key(key, static_cast<int64_t>(exp_sec - sec_now) * 1000LL);
            } else if (vt == ValueType::List) {
                uint32_t n = 0;
                if (!read_raw(&n, 4)) return false;
                for (uint32_t j = 0; j < n; ++j) {
                    std::string item;
                    if (!read_str(item)) return false;
                    if (!expired) { size_t nl = 0; bool wt = false; tmp.lpush_rpush(key, item, false, nl, wt); }
                }
                if (!expired && exp_sec > 0) tmp.expire_key(key, static_cast<int64_t>(exp_sec - sec_now) * 1000LL);
            } else if (vt == ValueType::Set) {
                uint32_t n = 0;
                if (!read_raw(&n, 4)) return false;
                for (uint32_t j = 0; j < n; ++j) {
                    std::string mem;
                    if (!read_str(mem)) return false;
                    if (!expired) { bool ad = false, wt = false; tmp.sadd(key, mem, ad, wt); }
                }
                if (!expired && exp_sec > 0) tmp.expire_key(key, static_cast<int64_t>(exp_sec - sec_now) * 1000LL);
            } else if (vt == ValueType::ZSet) {
                uint32_t n = 0;
                if (!read_raw(&n, 4)) return false;
                for (uint32_t j = 0; j < n; ++j) {
                    std::string mem;
                    double sc = 0;
                    if (!read_str(mem) || !read_raw(&sc, sizeof(double))) return false;
                    if (!expired) { bool ad = false, wt = false; tmp.zadd(key, sc, mem, ad, wt); }
                }
                if (!expired && exp_sec > 0) tmp.expire_key(key, static_cast<int64_t>(exp_sec - sec_now) * 1000LL);
            } else if (vt == ValueType::Stream) {
                uint64_t lms = 0, lseq = 0;
                uint32_t n = 0;
                if (!read_raw(&lms, 8) || !read_raw(&lseq, 8) || !read_raw(&n, 4)) return false;
                for (uint32_t j = 0; j < n; ++j) {
                    uint64_t ems = 0, eseq = 0;
                    uint32_t nf = 0;
                    if (!read_raw(&ems, 8) || !read_raw(&eseq, 8) || !read_raw(&nf, 4)) return false;
                    std::vector<std::pair<std::string, std::string>> fbuf;
                    fbuf.reserve(nf);
                    for (uint32_t k = 0; k < nf; ++k) {
                        std::string fk, fv;
                        if (!read_str(fk) || !read_str(fv)) return false;
                        fbuf.emplace_back(std::move(fk), std::move(fv));
                    }
                    if (!expired) {
                        std::vector<std::pair<std::string_view, std::string_view>> fsv;
                        fsv.reserve(fbuf.size());
                        for (const auto& [fk, fv] : fbuf) fsv.emplace_back(fk, fv);
                        StreamId out_id{}; bool wt = false; std::string err;
                        tmp.xadd(key, std::to_string(ems) + "-" + std::to_string(eseq), fsv, out_id, wt, err);
                    }
                }
                if (!expired && exp_sec > 0) tmp.expire_key(key, static_cast<int64_t>(exp_sec - sec_now) * 1000LL);
            } else {
                return false;
            }
        }
        if (pos != end) return false;

        // Commit swap cleanly
        int saved_wal_fd = wal_fd_;
        std::string saved_wal_path = std::move(wal_path_);
        bool saved_wal_fsync = wal_fsync_;
        wal_fd_ = -1;
        *this = std::move(tmp);
        wal_fd_ = saved_wal_fd;
        wal_path_ = std::move(saved_wal_path);
        wal_fsync_ = saved_wal_fsync;
        return true;
    }

private:
    SwissTable table_;
    SlabAllocator slab_;
    std::vector<std::unique_ptr<StructEntry>> structs_;
    std::vector<uint32_t> struct_free_ids_;
    std::unordered_map<uint64_t, uint64_t> subsec_ttls_;

    size_t max_memory_bytes_ = 0; // 0 = unlimited
    EvictionPolicy eviction_policy_ = EvictionPolicy::AllKeysLRU;
    size_t struct_bytes_ = 0;
    size_t expire_cursor_ = 0;
    size_t evict_cursor_ = 0;
    uint64_t lfu_rng_ = 0x9e3779b97f4a7c15ULL;

    inline void init_slot_evict(SlotEntry& s) noexcept {
        if (eviction_policy_ == EvictionPolicy::AllKeysLFU ||
            eviction_policy_ == EvictionPolicy::VolatileLFU) {
            s.lru_clock = lfu_init(now_ms());
        } else {
            s.lru_clock = lru_clock_16(now_ms());
        }
    }

    inline void touch_slot(SlotEntry& s) noexcept {
        if (eviction_policy_ == EvictionPolicy::AllKeysLFU ||
            eviction_policy_ == EvictionPolicy::VolatileLFU) {
            lfu_rng_ ^= lfu_rng_ << 13;
            lfu_rng_ ^= lfu_rng_ >> 7;
            lfu_rng_ ^= lfu_rng_ << 17;
            s.lru_clock = lfu_touch(s.lru_clock, now_ms(), lfu_rng_);
        } else {
            s.lru_clock = lru_clock_16(now_ms());
        }
    }
    ShardStats stats_{};

    int wal_fd_ = -1;
    std::string wal_path_;
    bool wal_fsync_ = false;
    bool wal_group_commit_ = false;
    bool wal_dirty_ = false;

    static void fsync_parent_dir(const std::string& path) noexcept {
        size_t slash = path.find_last_of('/');
        std::string dir = (slash == std::string::npos) ? "." : (slash == 0 ? "/" : path.substr(0, slash));
        int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY);
        if (dfd >= 0) {
            ::fsync(dfd);
            ::close(dfd);
        }
    }

    // Key extraction for SwissTable
    std::string_view entry_key(const SlotEntry& s) const noexcept {
        if (s.type == ValueType::String) {
            const uint8_t* p = slab_.ptr(s.handle);
            if (!p) return {};
            if (s.flags & 1U) {
                uint8_t klen = p[0];
                return std::string_view(reinterpret_cast<const char*>(p + 2), klen);
            }
            uint32_t klen = 0;
            std::memcpy(&klen, p, 4);
            return std::string_view(reinterpret_cast<const char*>(p + 8), klen);
        }
        uint32_t id = SlabAllocator::handle_slot(s.handle);
        return structs_[id]->key;
    }

    std::string_view string_val_sv(const SlotEntry& s) const noexcept {
        const uint8_t* p = slab_.ptr(s.handle);
        if (!p) return {};
        if (s.flags & 1U) {
            uint8_t klen = p[0];
            uint8_t vlen = p[1];
            return std::string_view(reinterpret_cast<const char*>(p + 2 + klen), vlen);
        }
        uint32_t klen = 0, vlen = 0;
        std::memcpy(&klen, p, 4);
        std::memcpy(&vlen, p + 4, 4);
        return std::string_view(reinterpret_cast<const char*>(p + 8 + klen), vlen);
    }

    uint64_t alloc_string_payload(std::string_view key, std::string_view val, uint8_t& out_flags) {
        uint8_t* dst = nullptr;
        if (key.size() <= 255 && val.size() <= 255) {
            out_flags = 1;
            uint64_t h = slab_.alloc(2 + key.size() + val.size(), &dst);
            dst[0] = static_cast<uint8_t>(key.size());
            dst[1] = static_cast<uint8_t>(val.size());
            if (!key.empty()) std::memcpy(dst + 2, key.data(), key.size());
            if (!val.empty()) std::memcpy(dst + 2 + key.size(), val.data(), val.size());
            return h;
        }
        out_flags = 0;
        uint64_t h = slab_.alloc(8 + key.size() + val.size(), &dst);
        uint32_t klen = static_cast<uint32_t>(key.size());
        uint32_t vlen = static_cast<uint32_t>(val.size());
        std::memcpy(dst, &klen, 4);
        std::memcpy(dst + 4, &vlen, 4);
        if (klen > 0) std::memcpy(dst + 8, key.data(), klen);
        if (vlen > 0) std::memcpy(dst + 8 + klen, val.data(), vlen);
        return h;
    }

    void free_slot_payload(const SlotEntry& s) noexcept {
        if (s.handle == kNullSlabHandle) return;
        subsec_ttls_.erase(s.handle);
        if (s.type == ValueType::String) {
            slab_.free_block(s.handle);
        } else {
            uint32_t id = SlabAllocator::handle_slot(s.handle);
            if (id < structs_.size() && structs_[id]) {
                struct_bytes_ -= structs_[id]->approx_bytes();
                structs_[id].reset();
                struct_free_ids_.push_back(id);
            }
        }
    }

    bool is_expired_slot(size_t idx, uint32_t sec_now, uint64_t ms_now) const noexcept {
        const SlotEntry& s = table_.slot(idx);
        if (s.expire_at == 0) return false;
        if (!subsec_ttls_.empty()) {
            auto it = subsec_ttls_.find(s.handle);
            if (it != subsec_ttls_.end()) {
                return ms_now >= it->second;
            }
        }
        return sec_now >= s.expire_at;
    }

    void erase_slot(size_t idx) noexcept {
        free_slot_payload(table_.slot(idx));
        table_.erase_at(idx);
    }

    int64_t find_live(std::string_view key) noexcept {
        uint64_t h = hash_sv(key);
        auto get_k = [this](const SlotEntry& se) { return this->entry_key(se); };
        int64_t idx = table_.find(key, h, get_k);
        if (idx < 0) return -1;
        if (is_expired_slot(static_cast<size_t>(idx), wall_sec(), wall_ms())) {
            erase_slot(static_cast<size_t>(idx));
            ++stats_.expired_keys;
            return -1;
        }
        return idx;
    }

    void apply_ttl_to_slot(SlotEntry& slot, int64_t ttl_ms) {
        subsec_ttls_.erase(slot.handle);
        if (ttl_ms < 0) {
            slot.expire_at = 0;
            return;
        }
        if (ttl_ms == 0) {
            slot.expire_at = 1; // already expired
            return;
        }
        uint64_t exp_ms = wall_ms() + static_cast<uint64_t>(ttl_ms);
        uint32_t exp_sec = static_cast<uint32_t>((exp_ms + 999ULL) / 1000ULL);
        if (exp_sec == 0) exp_sec = 1;
        slot.expire_at = exp_sec;
        if (ttl_ms < 5000 || (ttl_ms % 1000 != 0)) {
            subsec_ttls_[slot.handle] = exp_ms;
        }
    }

    bool ensure_memory(size_t incoming_bytes) noexcept {
        if (max_memory_bytes_ == 0) return true;
        if (memory_bytes() + incoming_bytes <= max_memory_bytes_) return true;
        if (eviction_policy_ == EvictionPolicy::NoEviction) return false;

        // First try active expiration
        active_expire_cycle(32);
        if (memory_bytes() + incoming_bytes <= max_memory_bytes_) return true;

        // Approximated-LRU or Scan-Resistant 0-Byte LFU eviction: sample 8 slots per victim
        bool is_lfu = (eviction_policy_ == EvictionPolicy::AllKeysLFU ||
                       eviction_policy_ == EvictionPolicy::VolatileLFU);
        bool volatile_only = (eviction_policy_ == EvictionPolicy::VolatileLRU ||
                              eviction_policy_ == EvictionPolicy::VolatileLFU);
        uint64_t ms_now = now_ms();
        uint16_t now_clk = lru_clock_16(ms_now);
        size_t cap = table_.capacity();
        size_t attempts = 0;
        while (memory_bytes() + incoming_bytes > max_memory_bytes_ && !table_.empty() && attempts < 256) {
            ++attempts;
            int64_t best_idx = -1;
            uint16_t best_score = 0;
            bool found_any = false;
            size_t sampled = 0;
            size_t steps = 0;
            while (sampled < 8 && steps < cap) {
                ++steps;
                evict_cursor_ = (evict_cursor_ + 1) & (cap - 1);
                if (!table_.is_slot_full(evict_cursor_)) continue;
                SlotEntry& e = table_.slot(evict_cursor_);
                if (volatile_only && e.expire_at == 0) continue;
                ++sampled;
                if (is_lfu) {
                    uint16_t updated = 0;
                    uint8_t freq = lfu_decay_and_read(e.lru_clock, ms_now, updated);
                    e.lru_clock = updated;
                    if (!found_any || freq <= best_score) {
                        best_score = freq;
                        best_idx = static_cast<int64_t>(evict_cursor_);
                        found_any = true;
                    }
                } else {
                    uint16_t idle = lru_idle_sec(now_clk, e.lru_clock);
                    if (!found_any || idle >= best_score) {
                        best_score = idle;
                        best_idx = static_cast<int64_t>(evict_cursor_);
                        found_any = true;
                    }
                }
            }
            if (best_idx < 0) break;
            erase_slot(static_cast<size_t>(best_idx));
            ++stats_.evicted_keys;
        }
        return memory_bytes() + incoming_bytes <= max_memory_bytes_;
    }

    template <typename T>
    T* find_struct(std::string_view key, ValueType expected, bool& wrong_type) noexcept {
        int64_t idx = find_live(key);
        if (idx < 0) return nullptr;
        SlotEntry& s = table_.slot(static_cast<size_t>(idx));
        if (s.type != expected) {
            wrong_type = true;
            return nullptr;
        }
        touch_slot(s);
        uint32_t id = SlabAllocator::handle_slot(s.handle);
        return std::get_if<T>(&structs_[id]->data);
    }

    template <typename T>
    T* get_or_create_struct(std::string_view key, ValueType vt, bool& wrong_type) {
        int64_t idx = find_live(key);
        if (idx >= 0) {
            SlotEntry& s = table_.slot(static_cast<size_t>(idx));
            if (s.type != vt) {
                wrong_type = true;
                return nullptr;
            }
            touch_slot(s);
            uint32_t id = SlabAllocator::handle_slot(s.handle);
            return std::get_if<T>(&structs_[id]->data);
        }
        if (!ensure_memory(sizeof(StructEntry) + key.size() + 64)) return nullptr;

        auto se = std::make_unique<StructEntry>();
        se->key = std::string(key);
        se->data = T{};
        size_t ab = se->approx_bytes();

        uint32_t id = 0;
        if (!struct_free_ids_.empty()) {
            id = struct_free_ids_.back();
            struct_free_ids_.pop_back();
            structs_[id] = std::move(se);
        } else {
            id = static_cast<uint32_t>(structs_.size());
            structs_.push_back(std::move(se));
        }
        struct_bytes_ += ab;

        uint64_t h = hash_sv(key);
        auto get_k = [this](const SlotEntry& slot_e) { return this->entry_key(slot_e); };
        auto [slot_idx, is_new] = table_.prepare_insert(key, h, get_k);
        (void)is_new;
        SlotEntry& slot = table_.slot(slot_idx);
        slot.handle = SlabAllocator::make_handle(250, 0, id);
        slot.type = vt;
        slot.expire_at = 0;
        init_slot_evict(slot);
        return std::get_if<T>(&structs_[id]->data);
    }

    // Binary WAL: [u32 magic 0x4B565731][u8 op][u32 exp][u32 klen][u32 vlen][u32 crc][key][val]
    void append_wal(uint8_t op, std::string_view key, std::string_view val, uint32_t exp_sec) noexcept {
        if (wal_fd_ < 0) return;
        uint32_t magic = 0x4B565731U;
        uint32_t klen = static_cast<uint32_t>(key.size());
        uint32_t vlen = static_cast<uint32_t>(val.size());

        uint8_t hdr[21];
        std::memcpy(hdr, &magic, 4);
        hdr[4] = op;
        std::memcpy(hdr + 5, &exp_sec, 4);
        std::memcpy(hdr + 9, &klen, 4);
        std::memcpy(hdr + 13, &vlen, 4);

        uint32_t crc = crc32_ieee(hdr + 4, 13);
        if (klen > 0) crc = crc32_ieee(key.data(), klen, crc);
        if (vlen > 0) crc = crc32_ieee(val.data(), vlen, crc);
        std::memcpy(hdr + 17, &crc, 4);

        size_t total = sizeof(hdr) + klen + vlen;
        auto write_buf = [&](const uint8_t* p, size_t n) -> bool {
            size_t off = 0;
            while (off < n) {
                ssize_t w = ::write(wal_fd_, p + off, n - off);
                if (w <= 0) {
                    if (w < 0 && errno == EINTR) continue;
                    return false;
                }
                off += static_cast<size_t>(w);
            }
            return true;
        };

        bool ok = false;
        if (total <= 4096) {
            uint8_t stack_buf[4096];
            std::memcpy(stack_buf, hdr, sizeof(hdr));
            if (klen > 0) std::memcpy(stack_buf + sizeof(hdr), key.data(), klen);
            if (vlen > 0) std::memcpy(stack_buf + sizeof(hdr) + klen, val.data(), vlen);
            ok = write_buf(stack_buf, total);
        } else {
            try {
                std::vector<uint8_t> heap_buf(total);
                std::memcpy(heap_buf.data(), hdr, sizeof(hdr));
                if (klen > 0) std::memcpy(heap_buf.data() + sizeof(hdr), key.data(), klen);
                if (vlen > 0) std::memcpy(heap_buf.data() + sizeof(hdr) + klen, val.data(), vlen);
                ok = write_buf(heap_buf.data(), total);
            } catch (...) {
                ok = false;
            }
        }
        if (ok && wal_fsync_) {
            if (wal_group_commit_) {
                wal_dirty_ = true;
            } else {
                ::fsync(wal_fd_);
            }
        }
    }

    size_t replay_wal(const std::string& path, size_t& out_valid_offset, size_t& out_file_size) {
        out_valid_offset = 0;
        out_file_size = 0;
        int fd = ::open(path.c_str(), O_RDONLY);
        if (fd < 0) return 0;
        std::vector<uint8_t> buf;
        uint8_t chunk[65536];
        while (true) {
            ssize_t r = ::read(fd, chunk, sizeof(chunk));
            if (r < 0) {
                if (errno == EINTR) continue;
                ::close(fd);
                return 0;
            }
            if (r == 0) break;
            buf.insert(buf.end(), chunk, chunk + r);
        }
        ::close(fd);
        out_file_size = buf.size();

        size_t pos = 0;
        size_t replayed = 0;
        uint32_t sec_now = wall_sec();
        uint64_t ms_now = wall_ms();
        while (buf.size() - pos >= 21) {
            uint32_t magic = 0;
            std::memcpy(&magic, buf.data() + pos, 4);
            if (magic != 0x4B565731U) break;
            uint8_t op = buf[pos + 4];
            uint32_t exp_sec = 0, klen = 0, vlen = 0, expected_crc = 0;
            std::memcpy(&exp_sec, buf.data() + pos + 5, 4);
            std::memcpy(&klen, buf.data() + pos + 9, 4);
            std::memcpy(&vlen, buf.data() + pos + 13, 4);
            std::memcpy(&expected_crc, buf.data() + pos + 17, 4);
            size_t rem = buf.size() - pos - 21;
            if (klen > rem || vlen > rem - klen) break; // torn tail -> stop cleanly

            uint32_t crc = crc32_ieee(buf.data() + pos + 4, 13);
            if (klen > 0) crc = crc32_ieee(buf.data() + pos + 21, klen, crc);
            if (vlen > 0) crc = crc32_ieee(buf.data() + pos + 21 + klen, vlen, crc);
            if (crc != expected_crc) break; // corrupted tail -> stop cleanly

            std::string_view key(reinterpret_cast<const char*>(buf.data() + pos + 21), klen);
            std::string_view val(reinterpret_cast<const char*>(buf.data() + pos + 21 + klen), vlen);
            switch (op) {
                case 1: // SET
                    if (exp_sec == 0 || exp_sec > sec_now) {
                        SetOptions opts;
                        if (exp_sec > 0) opts.ttl_ms = static_cast<int64_t>(exp_sec - sec_now) * 1000LL;
                        set_string(key, val, opts);
                    }
                    break;
                case 2: // DEL
                    del_key(key);
                    break;
                case 3: // EXPIRE
                    if (exp_sec == 0 || exp_sec <= sec_now) {
                        del_key(key);
                    } else {
                        expire_key(key, static_cast<int64_t>(exp_sec - sec_now) * 1000LL);
                    }
                    break;
                case 4: // PERSIST
                    persist_key(key);
                    break;
                case 5: // HSET ([u32 flen][field][fval])
                    if (val.size() >= 4) {
                        uint32_t flen = 0;
                        std::memcpy(&flen, val.data(), 4);
                        if (flen <= val.size() - 4) {
                            std::string_view f(val.data() + 4, flen);
                            std::string_view fv(val.data() + 4 + flen, val.size() - 4 - flen);
                            bool cr = false, wt = false;
                            hset(key, f, fv, cr, wt);
                        }
                    }
                    break;
                case 6: { // HDEL
                    bool del = false, wt = false;
                    hdel(key, val, del, wt);
                    break;
                }
                case 7: // HEXPIRE_FIELD ([u64 abs_exp_ms][field])
                    if (val.size() >= 8) {
                        uint64_t abs_ms = 0;
                        std::memcpy(&abs_ms, val.data(), 8);
                        std::string_view f(val.data() + 8, val.size() - 8);
                        std::vector<std::string_view> fl{f};
                        std::vector<int64_t> fres;
                        bool wt = false;
                        if (abs_ms == 0) {
                            hexpire_fields(key, fl, 0, true, fres, wt);
                        } else if (abs_ms <= ms_now) {
                            hexpire_fields(key, fl, 0, false, fres, wt);
                        } else {
                            hexpire_fields(key, fl, static_cast<int64_t>(abs_ms - ms_now), false, fres, wt);
                        }
                    }
                    break;
                case 8: { // LPUSH
                    size_t nl = 0; bool wt = false;
                    lpush_rpush(key, val, true, nl, wt);
                    break;
                }
                case 9: { // RPUSH
                    size_t nl = 0; bool wt = false;
                    lpush_rpush(key, val, false, nl, wt);
                    break;
                }
                case 10: { // LPOP
                    std::optional<std::string> out; bool wt = false;
                    lpop_rpop(key, true, out, wt);
                    break;
                }
                case 11: { // RPOP
                    std::optional<std::string> out; bool wt = false;
                    lpop_rpop(key, false, out, wt);
                    break;
                }
                case 12: { // SADD
                    bool ad = false, wt = false;
                    sadd(key, val, ad, wt);
                    break;
                }
                case 13: { // SREM
                    bool rm = false, wt = false;
                    srem(key, val, rm, wt);
                    break;
                }
                case 14: // ZADD ([double score][member])
                    if (val.size() >= sizeof(double)) {
                        double sc = 0.0;
                        std::memcpy(&sc, val.data(), sizeof(double));
                        std::string_view mem(val.data() + sizeof(double), val.size() - sizeof(double));
                        bool ad = false, wt = false;
                        zadd(key, sc, mem, ad, wt);
                    }
                    break;
                case 15: { // ZREM
                    bool rm = false, wt = false;
                    zrem(key, val, rm, wt);
                    break;
                }
                case 16: { // XADD
                    if (val.size() >= 20) {
                        uint64_t ems = 0, eseq = 0; uint32_t nf = 0;
                        std::memcpy(&ems, val.data(), 8);
                        std::memcpy(&eseq, val.data() + 8, 8);
                        std::memcpy(&nf, val.data() + 16, 4);
                        size_t off = 20;
                        std::vector<std::pair<std::string_view, std::string_view>> fsv;
                        bool valid = true;
                        for (uint32_t fi = 0; fi < nf; ++fi) {
                            if (val.size() - off < 4) { valid = false; break; }
                            uint32_t fl = 0; std::memcpy(&fl, val.data() + off, 4); off += 4;
                            if (val.size() - off < fl) { valid = false; break; }
                            std::string_view fk(val.data() + off, fl); off += fl;
                            if (val.size() - off < 4) { valid = false; break; }
                            uint32_t vl = 0; std::memcpy(&vl, val.data() + off, 4); off += 4;
                            if (val.size() - off < vl) { valid = false; break; }
                            std::string_view fv(val.data() + off, vl); off += vl;
                            fsv.emplace_back(fk, fv);
                        }
                        if (valid) {
                            StreamId out_id{}; bool wt = false; std::string err;
                            xadd(key, std::to_string(ems) + "-" + std::to_string(eseq), fsv, out_id, wt, err);
                        }
                    }
                    break;
                }
                case 17: { // XDEL
                    if (val.size() == 16) {
                        StreamId id{};
                        std::memcpy(&id.ms, val.data(), 8);
                        std::memcpy(&id.seq, val.data() + 8, 8);
                        bool del = false, wt = false;
                        xdel(key, id, del, wt);
                    }
                    break;
                }
                default:
                    break;
            }
            pos += 21 + static_cast<size_t>(klen) + static_cast<size_t>(vlen);
            ++replayed;
        }
        out_valid_offset = pos;
        return replayed;
    }
};

} // namespace oxnb::kv
