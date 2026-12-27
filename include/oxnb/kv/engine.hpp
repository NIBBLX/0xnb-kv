#pragma once

#include "oxnb/kv/common.hpp"
#include "oxnb/kv/resp.hpp"
#include "oxnb/kv/acl.hpp"
#include "oxnb/kv/geo.hpp"
#include "oxnb/kv/lua_engine.hpp"
#include "oxnb/kv/vector_index.hpp"
#include "oxnb/kv/shard.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <random>
#include <span>
#include <vector>

namespace oxnb::kv {

struct EngineConfig {
    uint32_t num_shards = 4;
    size_t max_memory_bytes = 0; // 0 = unlimited
    EvictionPolicy eviction_policy = EvictionPolicy::AllKeysLRU;
    std::string requirepass;
    std::string data_dir;
    bool enable_wal = false;
    bool wal_fsync = false;
    bool wal_group_commit = false;
    bool single_threaded = false;
    bool is_replica = false;
    std::string replica_host;
    uint16_t replica_port = 0;
    size_t repl_backlog_bytes = 4ULL * 1024ULL * 1024ULL; // 4 MiB circular PSYNC backlog
};

struct ClientMailbox {
    uint64_t client_id = 0;
    int wakeup_fd = -1; // eventfd owned by worker thread (protected by closed flag under mtx)
    std::atomic<bool> resp3{false};
    std::atomic<bool> has_push{false};
    bool closed = false;
    std::mutex mtx;
    std::string push_buf;

    void enqueue_push(std::string_view data) {
        int wfd = -1;
        {
            std::lock_guard<std::mutex> lk(mtx);
            if (closed) return;
            push_buf.append(data);
            has_push.store(true, std::memory_order_release);
            wfd = wakeup_fd;
        }
        if (wfd >= 0) {
            uint64_t one = 1;
            ssize_t r = ::write(wfd, &one, sizeof(one));
            (void)r;
        }
    }

    void drain_into(std::string& dst) {
        if (!has_push.load(std::memory_order_acquire)) return;
        std::lock_guard<std::mutex> lk(mtx);
        if (!push_buf.empty()) {
            dst.append(push_buf);
            push_buf.clear();
        }
        has_push.store(false, std::memory_order_release);
    }

    void mark_closed() {
        std::lock_guard<std::mutex> lk(mtx);
        closed = true;
        wakeup_fd = -1;
    }
};

struct ClientSessionState {
    bool authed = true;
    bool resp3 = false;
    bool in_multi = false;
    bool is_repl_client = false;
    bool in_lua_ro = false;
    uint32_t lua_depth = 0;
    std::string username = "default";
    uint32_t acl_perms = kAclAll;
    std::vector<std::vector<std::string>> tx_queue;
    std::shared_ptr<ClientMailbox> mailbox;
};

class Engine {
public:
    explicit Engine(EngineConfig cfg = {})
        : cfg_(std::move(cfg)), acl_(cfg_.requirepass) {
        if (cfg_.num_shards == 0) cfg_.num_shards = 1;
        init_repl_id();
        shards_.reserve(cfg_.num_shards);
        size_t per_shard_mem = cfg_.max_memory_bytes / cfg_.num_shards;
        for (uint32_t i = 0; i < cfg_.num_shards; ++i) {
            auto s = std::make_unique<AlignedShard>();
            s->shard.configure(per_shard_mem, cfg_.eviction_policy);
            s->shard.set_wal_group_commit(cfg_.wal_group_commit);
            shards_.push_back(std::move(s));
        }
        if (!cfg_.data_dir.empty()) {
            load_all();
            if (cfg_.enable_wal) {
                for (uint32_t i = 0; i < cfg_.num_shards; ++i) {
                    shards_[i]->shard.enable_wal(wal_path(i), cfg_.wal_fsync);
                    shards_[i]->shard.set_wal_group_commit(cfg_.wal_group_commit);
                }
            }
        }
    }

    ~Engine() {
        for (auto& s : shards_) {
            s->shard.close_wal();
        }
    }

    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    uint32_t num_shards() const noexcept { return cfg_.num_shards; }
    bool is_replica() const noexcept { return cfg_.is_replica; }
    bool auth_required() const { return acl_.default_requires_auth(); }
    bool check_auth(std::string_view pass) const {
        uint32_t perms = 0;
        return acl_.authenticate("default", pass, perms);
    }
    void prefetch_key(std::string_view key) const noexcept {
        uint32_t sid = shard_for_key(key, cfg_.num_shards);
        shards_[sid]->shard.prefetch_key(key);
    }
    void flush_wal_batch() {
        if (!cfg_.enable_wal || !cfg_.wal_fsync || !cfg_.wal_group_commit) return;
        for (auto& s : shards_) {
            OptLock lk(s->mtx, !(cfg_.single_threaded && cfg_.num_shards == 1));
            s->shard.flush_wal_fsync();
        }
    }

    std::shared_ptr<ClientMailbox> register_client(int wakeup_fd) {
        auto mb = std::make_shared<ClientMailbox>();
        mb->client_id = next_client_id_.fetch_add(1, std::memory_order_relaxed);
        mb->wakeup_fd = wakeup_fd;
        std::lock_guard<std::mutex> lk(broker_mtx_);
        clients_[mb->client_id] = mb;
        return mb;
    }

    void unregister_client(const std::shared_ptr<ClientMailbox>& mb) {
        if (!mb) return;
        mb->mark_closed();
        std::lock_guard<std::mutex> lk(broker_mtx_);
        uint64_t cid = mb->client_id;
        clients_.erase(cid);
        replica_clients_.erase(cid);
        // Remove Pub/Sub subscriptions
        auto sit = client_channels_.find(cid);
        if (sit != client_channels_.end()) {
            for (const auto& ch : sit->second) {
                auto cit = channel_subs_.find(ch);
                if (cit != channel_subs_.end()) {
                    cit->second.erase(cid);
                    if (cit->second.empty()) channel_subs_.erase(cit);
                }
            }
            client_channels_.erase(sit);
        }
        // Remove CLIENT TRACKING state
        bcast_clients_.erase(cid);
        auto p2p = client_tracked_keys_.find(cid);
        if (p2p != client_tracked_keys_.end()) {
            for (const auto& k : p2p->second) {
                auto kit = key_trackers_.find(k);
                if (kit != key_trackers_.end()) {
                    kit->second.erase(cid);
                    if (kit->second.empty()) key_trackers_.erase(kit);
                }
            }
            client_tracked_keys_.erase(p2p);
        }
        p2p_clients_.erase(cid);
        sync_broker_atomics_locked();
    }

    // Direct C++ Embedded API (30-60 ns hot path!)
    bool set(std::string_view key, std::string_view val, int64_t ttl_ms = -1) {
        uint32_t sid = shard_for_key(key, cfg_.num_shards);
        bool ok = false;
        {
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            SetOptions opts;
            opts.ttl_ms = ttl_ms;
            ok = shards_[sid]->shard.set_string(key, val, opts).ok;
        }
        if (ok) notify_key_mutation(key, 0);
        return ok;
    }

    std::optional<std::string> get(std::string_view key) {
        uint32_t sid = shard_for_key(key, cfg_.num_shards);
        std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
        std::optional<std::string> out;
        bool wt = false;
        shards_[sid]->shard.get_string(key, out, wt);
        return out;
    }

    bool get_into(std::string_view key, std::string& out) {
        uint32_t sid = shard_for_key(key, cfg_.num_shards);
        std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
        auto sv = shards_[sid]->shard.get_sv(key);
        if (!sv) return false;
        out.assign(sv->data(), sv->size());
        return true;
    }

    bool del(std::string_view key) {
        uint32_t sid = shard_for_key(key, cfg_.num_shards);
        bool ok = false;
        {
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            ok = shards_[sid]->shard.del_key(key);
        }
        if (ok) notify_key_mutation(key, 0);
        return ok;
    }

    size_t dbsize() const {
        size_t total = 0;
        for (const auto& s : shards_) {
            std::lock_guard<std::mutex> lk(s->mtx);
            total += s->shard.key_count();
        }
        return total;
    }

    size_t memory_bytes() const {
        size_t total = 0;
        for (const auto& s : shards_) {
            std::lock_guard<std::mutex> lk(s->mtx);
            total += s->shard.memory_bytes();
        }
        return total;
    }

    void active_expire_tick(uint32_t shard_idx, size_t samples = 20) {
        if (shard_idx >= cfg_.num_shards) return;
        std::lock_guard<std::mutex> lk(shards_[shard_idx]->mtx);
        shards_[shard_idx]->shard.active_expire_cycle(samples);
    }

    void active_expire_tick_worker(uint32_t worker_id, uint32_t num_workers, size_t samples = 20) {
        if (num_workers == 0) return;
        for (uint32_t sid = worker_id; sid < cfg_.num_shards; sid += num_workers) {
            OptLock lk(shards_[sid]->mtx, !(cfg_.single_threaded && cfg_.num_shards == 1));
            shards_[sid]->shard.active_expire_cycle(samples);
        }
    }

    const std::string& repl_id() const noexcept { return repl_id_; }
    uint64_t repl_offset() const noexcept { return repl_offset_atomic_.load(std::memory_order_acquire); }

    bool save_all() {
        if (cfg_.data_dir.empty()) return false;
        bool all_ok = true;
        for (uint32_t i = 0; i < cfg_.num_shards; ++i) {
            std::lock_guard<std::mutex> lk(shards_[i]->mtx);
            if (!shards_[i]->shard.save_snapshot(snap_path(i))) all_ok = false;
        }
        return all_ok;
    }

    bool load_all() {
        if (cfg_.data_dir.empty()) return false;
        bool any_loaded = false;
        for (uint32_t i = 0; i < cfg_.num_shards; ++i) {
            std::lock_guard<std::mutex> lk(shards_[i]->mtx);
            if (shards_[i]->shard.load_snapshot(snap_path(i))) any_loaded = true;
        }
        return any_loaded;
    }

    // Convenience overload for stateless/unit-test callers
    bool execute_resp(const std::vector<std::string_view>& args,
                      bool& authed,
                      bool& resp3,
                      std::string& out) {
        ClientSessionState st;
        st.authed = authed;
        st.resp3 = resp3;
        bool keep = execute_resp(args, st, out);
        authed = st.authed;
        resp3 = st.resp3;
        return keep;
    }

    // Vector overload forwarding to zero-allocation span executor
    bool execute_resp(const std::vector<std::string_view>& args,
                      ClientSessionState& sess,
                      std::string& out) {
        return execute_resp(std::span<const std::string_view>(args.data(), args.size()), sess, out);
    }

    // Full stateful RESP2/RESP3 executor (zero-allocation span hot path!)
    bool execute_resp(std::span<const std::string_view> args,
                      ClientSessionState& sess,
                      std::string& out) {
        if (args.empty()) {
            RespWriter::append_error(out, "ERR empty command");
            return true;
        }

        char cmd_buf[32];
        std::string_view cmd = to_upper_cmd(args[0], cmd_buf, sizeof(cmd_buf));

        // Transaction control commands
        if (cmd == "MULTI") {
            if (auth_required() && !sess.authed) {
                RespWriter::append_error(out, "NOAUTH Authentication required.");
                return true;
            }
            if (sess.in_multi) {
                RespWriter::append_error(out, "ERR MULTI calls can not be nested");
                return true;
            }
            sess.in_multi = true;
            sess.tx_queue.clear();
            RespWriter::append_ok(out);
            return true;
        }
        if (cmd == "DISCARD") {
            if (!sess.in_multi) {
                RespWriter::append_error(out, "ERR DISCARD without MULTI");
                return true;
            }
            sess.in_multi = false;
            sess.tx_queue.clear();
            RespWriter::append_ok(out);
            return true;
        }
        if (cmd == "EXEC") {
            if (!sess.in_multi) {
                RespWriter::append_error(out, "ERR EXEC without MULTI");
                return true;
            }
            sess.in_multi = false;
            auto queue = std::move(sess.tx_queue);
            sess.tx_queue.clear();
            RespWriter::append_array_hdr(out, queue.size());
            std::vector<std::string_view> sv_args;
            for (const auto& qargs : queue) {
                sv_args.clear();
                sv_args.reserve(qargs.size());
                for (const auto& s : qargs) sv_args.emplace_back(s);
                if (!sv_args.empty()) {
                    char qbuf[32];
                    std::string_view qcmd = to_upper_cmd(sv_args[0], qbuf, sizeof(qbuf));
                    execute_single(std::span<const std::string_view>(sv_args.data(), sv_args.size()), qcmd, sess, out);
                }
            }
            return true;
        }
        if (sess.in_multi && cmd != "QUIT") {
            static constexpr size_t kMaxTxQueueCmds = 10000;
            if (sess.tx_queue.size() >= kMaxTxQueueCmds) {
                RespWriter::append_error(out, "ERR MULTI queue limit exceeded");
                return true;
            }
            std::vector<std::string> copy;
            copy.reserve(args.size());
            for (auto a : args) copy.emplace_back(a);
            sess.tx_queue.push_back(std::move(copy));
            RespWriter::append_simple(out, "QUEUED");
            return true;
        }

        return execute_single(args, cmd, sess, out);
    }

private:
    struct alignas(64) AlignedShard {
        mutable std::mutex mtx;
        Shard shard;
    };

    struct OptLock {
        std::mutex* m = nullptr;
        OptLock(std::mutex& mtx, bool lock_now) : m(lock_now ? &mtx : nullptr) {
            if (m) m->lock();
        }
        ~OptLock() { if (m) m->unlock(); }
        OptLock(const OptLock&) = delete;
        OptLock& operator=(const OptLock&) = delete;
    };

    EngineConfig cfg_;
    AclStore acl_;
    lua::ScriptCache lua_cache_;
    VectorStore vectors_;
    std::vector<std::unique_ptr<AlignedShard>> shards_;
    std::unordered_set<uint64_t> replica_clients_;

    static bool is_write_cmd(std::string_view cmd) noexcept {
        return cmd == "SET" || cmd == "SETEX" || cmd == "PSETEX" || cmd == "DEL" ||
               cmd == "EXPIRE" || cmd == "PEXPIRE" || cmd == "PERSIST" ||
               cmd == "INCR" || cmd == "DECR" || cmd == "INCRBY" || cmd == "DECRBY" ||
               cmd == "APPEND" || cmd == "MSET" ||
               cmd == "HSET" || cmd == "HDEL" || cmd == "HINCRBY" ||
               cmd == "HEXPIRE" || cmd == "HPEXPIRE" || cmd == "HPERSIST" ||
               cmd == "LPUSH" || cmd == "RPUSH" || cmd == "LPOP" || cmd == "RPOP" ||
               cmd == "SADD" || cmd == "SREM" ||
               cmd == "ZADD" || cmd == "ZREM" || cmd == "ZINCRBY" ||
               cmd == "GEOADD" || cmd == "XADD" || cmd == "XDEL" ||
               cmd == "SETBIT" || cmd == "PFADD" || cmd == "VADD" || cmd == "VDEL" ||
               cmd == "FLUSHDB" || cmd == "FLUSHALL";
    }

    // Circular replication backlog for PSYNC partial delta resync (Valkey 9 style)
    std::string repl_id_;
    std::vector<char> repl_backlog_;
    uint64_t repl_offset_ = 0;            // protected by broker_mtx_
    uint64_t repl_backlog_len_ = 0;       // valid bytes currently in circular buffer
    std::atomic<uint64_t> repl_offset_atomic_{0};
    alignas(64) std::atomic<uint32_t> p2p_tracker_count_{0};
    alignas(64) std::atomic<uint32_t> mutation_tracker_count_{0};
    alignas(64) std::atomic<uint32_t> replica_count_{0};
    alignas(64) std::atomic<bool> repl_backlog_active_{false};

    void init_repl_id() {
        static constexpr char kHex[] = "0123456789abcdef";
        std::random_device rd;
        uint64_t s0 = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd()) ^ now_ns();
        uint64_t s1 = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd()) ^ reinterpret_cast<uintptr_t>(this);
        repl_id_.clear();
        repl_id_.reserve(40);
        for (int i = 0; i < 40; ++i) {
            s0 ^= s0 << 13; s0 ^= s0 >> 7; s0 ^= s0 << 17;
            uint64_t v = s0 ^ (s1 + static_cast<uint64_t>(i) * 0x9e3779b97f4a7c15ULL);
            repl_id_.push_back(kHex[v & 0xFU]);
        }
    }

    void sync_broker_atomics_locked() noexcept {
        p2p_tracker_count_.store(static_cast<uint32_t>(p2p_clients_.size()), std::memory_order_release);
        mutation_tracker_count_.store(
            static_cast<uint32_t>(bcast_clients_.size() + key_trackers_.size()),
            std::memory_order_release);
        replica_count_.store(static_cast<uint32_t>(replica_clients_.size()), std::memory_order_release);
    }

    void append_repl_backlog_locked(std::string_view wire) {
        if (cfg_.repl_backlog_bytes == 0) return;
        if (repl_backlog_.empty()) {
            repl_backlog_.resize(cfg_.repl_backlog_bytes);
            repl_backlog_active_.store(true, std::memory_order_release);
        }
        const size_t cap = repl_backlog_.size();
        for (size_t i = 0; i < wire.size(); ) {
            size_t pos = static_cast<size_t>((repl_offset_ + i) % cap);
            size_t chunk = std::min(wire.size() - i, cap - pos);
            std::memcpy(repl_backlog_.data() + pos, wire.data() + i, chunk);
            i += chunk;
        }
        repl_offset_ += wire.size();
        repl_backlog_len_ = std::min<uint64_t>(repl_backlog_len_ + wire.size(), static_cast<uint64_t>(cap));
        repl_offset_atomic_.store(repl_offset_, std::memory_order_release);
    }

    bool read_repl_backlog_locked(uint64_t from_offset, std::string& out) const {
        if (repl_backlog_.empty()) return false;
        uint64_t min_offset = repl_offset_ - repl_backlog_len_;
        if (from_offset < min_offset || from_offset > repl_offset_) return false;
        uint64_t delta = repl_offset_ - from_offset;
        if (delta == 0) return true;
        const size_t cap = repl_backlog_.size();
        out.reserve(out.size() + static_cast<size_t>(delta));
        uint64_t cur = from_offset;
        while (cur < repl_offset_) {
            size_t pos = static_cast<size_t>(cur % cap);
            size_t chunk = static_cast<size_t>(std::min<uint64_t>(repl_offset_ - cur, cap - pos));
            out.append(repl_backlog_.data() + pos, chunk);
            cur += chunk;
        }
        return true;
    }

    static bool is_admin_cmd(std::string_view cmd) noexcept {
        return cmd == "ACL" || cmd == "SAVE" || cmd == "BGSAVE" ||
               cmd == "FLUSHDB" || cmd == "FLUSHALL" ||
               cmd == "REPLSYNC" || cmd == "PSYNC";
    }

    void broadcast_to_replicas(std::span<const std::string_view> args) {
        if (replica_count_.load(std::memory_order_acquire) == 0 &&
            !repl_backlog_active_.load(std::memory_order_acquire)) {
            return;
        }
        std::string wire;
        wire.reserve(64);
        RespWriter::append_array_hdr(wire, args.size());
        for (auto a : args) RespWriter::append_bulk(wire, a);

        std::vector<std::shared_ptr<ClientMailbox>> targets;
        {
            std::lock_guard<std::mutex> lk(broker_mtx_);
            if (repl_backlog_active_.load(std::memory_order_relaxed) || !replica_clients_.empty()) {
                append_repl_backlog_locked(wire);
            }
            if (replica_clients_.empty()) return;
            targets.reserve(replica_clients_.size());
            for (uint64_t rcid : replica_clients_) {
                auto it = clients_.find(rcid);
                if (it != clients_.end()) targets.push_back(it->second);
            }
        }
        for (const auto& mb : targets) mb->enqueue_push(wire);
    }

    void dump_full_sync_resp(std::string& out) {
        // Dump all live keys across all shards as RESP commands for initial replica sync
        auto emit_cmd = [&](std::initializer_list<std::string_view> parts) {
            RespWriter::append_array_hdr(out, parts.size());
            for (auto sv : parts) RespWriter::append_bulk(out, sv);
        };
        for (uint32_t sid = 0; sid < cfg_.num_shards; ++sid) {
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            auto& sh = shards_[sid]->shard;
            size_t cursor = 0;
            do {
                auto [next_c, keys] = sh.scan(cursor, 256);
                for (const auto& k : keys) {
                    auto vt = sh.key_type(k);
                    if (!vt) continue;
                    if (*vt == ValueType::String) {
                        std::optional<std::string> v; bool wt = false;
                        if (sh.get_string(k, v, wt) && v) emit_cmd({"SET", k, *v});
                    } else if (*vt == ValueType::Hash) {
                        std::vector<std::pair<std::string, std::string>> hvs; bool wt = false;
                        if (sh.hgetall(k, hvs, wt)) {
                            for (const auto& [fk, fv] : hvs) emit_cmd({"HSET", k, fk, fv});
                        }
                    } else if (*vt == ValueType::List) {
                        std::vector<std::string> items; bool wt = false;
                        if (sh.lrange(k, 0, -1, items, wt)) {
                            for (const auto& it : items) emit_cmd({"RPUSH", k, it});
                        }
                    } else if (*vt == ValueType::Set) {
                        std::vector<std::string> mems; bool wt = false;
                        if (sh.smembers(k, mems, wt)) {
                            for (const auto& m : mems) emit_cmd({"SADD", k, m});
                        }
                    } else if (*vt == ValueType::ZSet) {
                        std::vector<std::pair<std::string, double>> zs; bool wt = false;
                        if (sh.zrange(k, 0, -1, false, true, zs, wt)) {
                            for (const auto& [m, sc] : zs) { std::string scs = format_double(sc); emit_cmd({"ZADD", k, scs, m}); }
                        }
                    } else if (*vt == ValueType::Stream) {
                        std::vector<StreamEntry> ents; bool wt = false;
                        if (sh.xrange(k, {0, 0}, {UINT64_MAX, UINT64_MAX}, false, 0, ents, wt)) {
                            for (const auto& e : ents) {
                                std::string id_s = e.id.to_string();
                                RespWriter::append_array_hdr(out, 3 + e.fields.size() * 2);
                                RespWriter::append_bulk(out, "XADD");
                                RespWriter::append_bulk(out, k);
                                RespWriter::append_bulk(out, id_s);
                                for (const auto& [fk, fv] : e.fields) {
                                    RespWriter::append_bulk(out, fk);
                                    RespWriter::append_bulk(out, fv);
                                }
                            }
                        }
                    }
                    int64_t pttl = sh.pttl_key(k);
                    if (pttl > 0) {
                        std::string ps = std::to_string(pttl);
                        emit_cmd({"PEXPIRE", k, ps});
                    }
                }
                cursor = next_c;
            } while (cursor != 0);
        }
    }

    // Pub/Sub & Client-Side Tracking broker
    std::atomic<uint64_t> next_client_id_{1};
    std::mutex broker_mtx_;
    std::unordered_map<uint64_t, std::shared_ptr<ClientMailbox>> clients_;
    std::unordered_map<std::string, std::unordered_set<uint64_t>> channel_subs_;
    std::unordered_map<uint64_t, std::unordered_set<std::string>> client_channels_;
    std::unordered_map<uint64_t, std::vector<std::string>> bcast_clients_; // cid -> prefixes (empty = all)
    std::unordered_set<uint64_t> p2p_clients_;
    std::unordered_map<std::string, std::unordered_set<uint64_t>> key_trackers_;
    std::unordered_map<uint64_t, std::unordered_set<std::string>> client_tracked_keys_;

    std::string snap_path(uint32_t i) const {
        return cfg_.data_dir + "/shard_" + std::to_string(i) + ".oxkv";
    }
    std::string wal_path(uint32_t i) const {
        return cfg_.data_dir + "/shard_" + std::to_string(i) + ".wal";
    }

    void track_key_read(std::string_view key, uint64_t cid) {
        if (cid == 0 || p2p_tracker_count_.load(std::memory_order_acquire) == 0) return;
        std::lock_guard<std::mutex> lk(broker_mtx_);
        if (p2p_clients_.find(cid) == p2p_clients_.end()) return;
        std::string ks(key);
        key_trackers_[ks].insert(cid);
        client_tracked_keys_[cid].insert(std::move(ks));
        sync_broker_atomics_locked();
    }

    void notify_key_mutation(std::string_view key, uint64_t writer_cid) {
        if (mutation_tracker_count_.load(std::memory_order_acquire) == 0) return;
        std::vector<std::shared_ptr<ClientMailbox>> targets;
        {
            std::lock_guard<std::mutex> lk(broker_mtx_);
            if (bcast_clients_.empty() && key_trackers_.empty()) return;

            std::unordered_set<uint64_t> target_ids;
            // BCAST prefix matching
            for (const auto& [cid, prefixes] : bcast_clients_) {
                if (cid == writer_cid) continue;
                if (prefixes.empty()) {
                    target_ids.insert(cid);
                } else {
                    for (const auto& p : prefixes) {
                        if (key.size() >= p.size() && key.compare(0, p.size(), p) == 0) {
                            target_ids.insert(cid);
                            break;
                        }
                    }
                }
            }
            // P2P key tracking
            auto kit = key_trackers_.find(std::string(key));
            if (kit != key_trackers_.end()) {
                for (uint64_t cid : kit->second) {
                    if (cid != writer_cid) target_ids.insert(cid);
                }
                key_trackers_.erase(kit);
                sync_broker_atomics_locked();
            }
            for (uint64_t cid : target_ids) {
                auto cit = clients_.find(cid);
                if (cit != clients_.end()) targets.push_back(cit->second);
            }
        }
        if (targets.empty()) return;
        std::string msg_r3, msg_r2;
        msg_r3.reserve(48 + key.size());
        msg_r3.append(">2\r\n$10\r\ninvalidate\r\n*1\r\n");
        RespWriter::append_bulk(msg_r3, key);
        msg_r2.reserve(48 + key.size());
        msg_r2.append("*2\r\n$10\r\ninvalidate\r\n*1\r\n");
        RespWriter::append_bulk(msg_r2, key);
        for (const auto& mb : targets) {
            mb->enqueue_push(mb->resp3.load(std::memory_order_relaxed) ? msg_r3 : msg_r2);
        }
    }

    bool execute_single(std::span<const std::string_view> args,
                        std::string_view cmd,
                        ClientSessionState& sess,
                        std::string& out) {
        uint64_t cid = sess.mailbox ? sess.mailbox->client_id : 0;

        if (cmd == "QUIT") {
            RespWriter::append_ok(out);
            return false;
        }
        if (cmd == "AUTH") {
            if (args.size() == 2) {
                uint32_t perms = 0;
                if (acl_.authenticate("default", args[1], perms)) {
                    sess.authed = true;
                    sess.username = "default";
                    sess.acl_perms = perms;
                    RespWriter::append_ok(out);
                } else {
                    RespWriter::append_error(out, "WRONGPASS invalid username-password pair or user is disabled.");
                }
            } else if (args.size() == 3) {
                uint32_t perms = 0;
                if (acl_.authenticate(args[1], args[2], perms)) {
                    sess.authed = true;
                    sess.username = std::string(args[1]);
                    sess.acl_perms = perms;
                    RespWriter::append_ok(out);
                } else {
                    RespWriter::append_error(out, "WRONGPASS invalid username-password pair or user is disabled.");
                }
            } else {
                RespWriter::append_error(out, "ERR wrong number of arguments for 'auth' command");
            }
            return true;
        }
        if (cmd == "HELLO") {
            int proto = sess.resp3 ? 3 : 2;
            if (args.size() >= 2) {
                if (!parse_int(args[1], proto) || (proto != 2 && proto != 3)) {
                    RespWriter::append_error(out, "NOPROTO unsupported protocol version");
                    return true;
                }
            }
            for (size_t i = 2; i < args.size(); ++i) {
                char opt_buf[16];
                std::string_view opt = to_upper_cmd(args[i], opt_buf, sizeof(opt_buf));
                if (opt == "AUTH" && i + 2 < args.size()) {
                    uint32_t perms = 0;
                    if (!acl_.authenticate(args[i + 1], args[i + 2], perms)) {
                        RespWriter::append_error(out, "WRONGPASS invalid username-password pair");
                        return true;
                    }
                    sess.authed = true;
                    sess.username = std::string(args[i + 1]);
                    sess.acl_perms = perms;
                    i += 2;
                }
            }
            if (auth_required() && !sess.authed) {
                RespWriter::append_error(out, "NOAUTH Authentication required.");
                return true;
            }
            sess.resp3 = (proto == 3);
            if (sess.mailbox) {
                sess.mailbox->resp3.store(sess.resp3, std::memory_order_relaxed);
            }
            if (sess.resp3) RespWriter::append_map_hdr(out, 5);
            else            RespWriter::append_array_hdr(out, 10);
            RespWriter::append_bulk(out, "server");  RespWriter::append_bulk(out, "0xNB-KV");
            RespWriter::append_bulk(out, "version"); RespWriter::append_bulk(out, "4.1.0");
            RespWriter::append_bulk(out, "proto");   RespWriter::append_int(out, proto);
            RespWriter::append_bulk(out, "mode");    RespWriter::append_bulk(out, cfg_.is_replica ? "replica" : "standalone");
            RespWriter::append_bulk(out, "shards");  RespWriter::append_int(out, cfg_.num_shards);
            return true;
        }

        if (auth_required() && !sess.authed) {
            RespWriter::append_error(out, "NOAUTH Authentication required.");
            return true;
        }
        // ACL & Replica read-only checks
        if (!sess.is_repl_client) {
            if (is_write_cmd(cmd)) {
                if (sess.in_lua_ro) {
                    RespWriter::append_error(out, "ERR Write commands are not allowed from read-only scripts.");
                    return true;
                }
                if (cfg_.is_replica) {
                    RespWriter::append_error(out, "READONLY You can't write against a read only replica.");
                    return true;
                }
                if (!(sess.acl_perms & kAclWrite)) {
                    RespWriter::append_error(out, "NOPERM this user has no permissions to run the '" + std::string(args[0]) + "' command");
                    return true;
                }
            } else if (is_admin_cmd(cmd) && !(sess.acl_perms & kAclAdmin)) {
                bool is_acl_whoami = false;
                if (cmd == "ACL" && args.size() == 2) {
                    char sb[16];
                    is_acl_whoami = (to_upper_cmd(args[1], sb, sizeof(sb)) == "WHOAMI");
                }
                if (!is_acl_whoami) {
                    RespWriter::append_error(out, "NOPERM this user has no permissions to run the '" + std::string(args[0]) + "' command");
                    return true;
                }
            } else if (false) {
                RespWriter::append_error(out, "NOPERM this user has no permissions to run the '" + std::string(args[0]) + "' command");
                return true;
            } else if (cmd != "PING" && cmd != "ECHO" && cmd != "QUIT" && cmd != "ROLE" && !(sess.acl_perms & kAclRead)) {
                RespWriter::append_error(out, "NOPERM this user has no permissions to run the '" + std::string(args[0]) + "' command");
                return true;
            }
        }
        // Stream live write mutations to connected replicas after execution
        const bool repl_needed = !cfg_.is_replica &&
                                 (replica_count_.load(std::memory_order_acquire) > 0 ||
                                  repl_backlog_active_.load(std::memory_order_acquire)) &&
                                 is_write_cmd(cmd);
        struct ReplGuard {
            Engine* eng;
            std::span<const std::string_view> a;
            bool active;
            size_t out_before;
            const std::string& out_ref;
            ~ReplGuard() {
                if (active && out_ref.size() > out_before && out_ref[out_before] != '-') {
                    eng->broadcast_to_replicas(a);
                }
            }
        } repl_guard{this, args, repl_needed, out.size(), out};

        if (cmd == "PING") {
            if (args.size() == 1) RespWriter::append_pong(out);
            else if (args.size() == 2) RespWriter::append_bulk(out, args[1]);
            else RespWriter::append_error(out, "ERR wrong number of arguments for 'ping' command");
            return true;
        }
        if (cmd == "ECHO") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments for 'echo' command"); return true; }
            RespWriter::append_bulk(out, args[1]);
            return true;
        }
        if (cmd == "SELECT") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments for 'select' command"); return true; }
            int64_t idx = -1;
            if (!parse_int64(args[1], idx) || idx != 0) RespWriter::append_error(out, "ERR DB index is out of range");
            else RespWriter::append_ok(out);
            return true;
        }
        if (cmd == "CLIENT") {
            if (args.size() >= 3) {
                char sub[16];
                if (to_upper_cmd(args[1], sub, sizeof(sub)) == "TRACKING") {
                    if (!sess.mailbox) {
                        RespWriter::append_error(out, "ERR CLIENT TRACKING requires server connection");
                        return true;
                    }
                    char mode_b[16];
                    auto mode = to_upper_cmd(args[2], mode_b, sizeof(mode_b));
                    std::lock_guard<std::mutex> lk(broker_mtx_);
                    if (mode == "OFF") {
                        bcast_clients_.erase(cid);
                        p2p_clients_.erase(cid);
                        sync_broker_atomics_locked();
                        RespWriter::append_ok(out);
                        return true;
                    } else if (mode == "ON") {
                        bool bcast = false;
                        std::vector<std::string> prefixes;
                        for (size_t i = 3; i < args.size(); ++i) {
                            char o[16];
                            auto opt = to_upper_cmd(args[i], o, sizeof(o));
                            if (opt == "BCAST") {
                                bcast = true;
                            } else if (opt == "PREFIX" && i + 1 < args.size()) {
                                prefixes.emplace_back(args[++i]);
                            }
                        }
                        if (bcast) {
                            bcast_clients_[cid] = std::move(prefixes);
                            p2p_clients_.erase(cid);
                        } else {
                            p2p_clients_.insert(cid);
                            bcast_clients_.erase(cid);
                        }
                        sync_broker_atomics_locked();
                        RespWriter::append_ok(out);
                        return true;
                    }
                }
            }
            RespWriter::append_ok(out);
            return true;
        }
        if (cmd == "COMMAND") {
            if (args.size() >= 2) {
                char sub[16];
                if (to_upper_cmd(args[1], sub, sizeof(sub)) == "COUNT") {
                    RespWriter::append_int(out, 55);
                    return true;
                }
            }
            RespWriter::append_array_hdr(out, 0);
            return true;
        }

        // ---- PUB/SUB ----
        if (cmd == "SUBSCRIBE") {
            if (args.size() < 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            if (!sess.mailbox) { RespWriter::append_error(out, "ERR SUBSCRIBE requires server connection"); return true; }
            std::lock_guard<std::mutex> lk(broker_mtx_);
            for (size_t i = 1; i < args.size(); ++i) {
                std::string ch(args[i]);
                channel_subs_[ch].insert(cid);
                client_channels_[cid].insert(ch);
                size_t total = client_channels_[cid].size();
                if (sess.resp3) out.append(">3\r\n");
                else            out.append("*3\r\n");
                RespWriter::append_bulk(out, "subscribe");
                RespWriter::append_bulk(out, ch);
                RespWriter::append_int(out, static_cast<int64_t>(total));
            }
            return true;
        }
        if (cmd == "UNSUBSCRIBE") {
            if (!sess.mailbox) { RespWriter::append_error(out, "ERR UNSUBSCRIBE requires server connection"); return true; }
            std::lock_guard<std::mutex> lk(broker_mtx_);
            std::vector<std::string> targets;
            if (args.size() == 1) {
                auto it = client_channels_.find(cid);
                if (it != client_channels_.end()) targets.assign(it->second.begin(), it->second.end());
            } else {
                for (size_t i = 1; i < args.size(); ++i) targets.emplace_back(args[i]);
            }
            if (targets.empty()) {
                out.append(sess.resp3 ? ">3\r\n" : "*3\r\n");
                RespWriter::append_bulk(out, "unsubscribe");
                RespWriter::append_null_bulk(out, sess.resp3);
                RespWriter::append_int(out, 0);
                return true;
            }
            for (const auto& ch : targets) {
                auto cit = channel_subs_.find(ch);
                if (cit != channel_subs_.end()) {
                    cit->second.erase(cid);
                    if (cit->second.empty()) channel_subs_.erase(cit);
                }
                client_channels_[cid].erase(ch);
                size_t rem = client_channels_[cid].size();
                out.append(sess.resp3 ? ">3\r\n" : "*3\r\n");
                RespWriter::append_bulk(out, "unsubscribe");
                RespWriter::append_bulk(out, ch);
                RespWriter::append_int(out, static_cast<int64_t>(rem));
            }
            return true;
        }
        if (cmd == "PUBLISH") {
            if (args.size() != 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            std::vector<std::shared_ptr<ClientMailbox>> receivers;
            {
                std::lock_guard<std::mutex> lk(broker_mtx_);
                auto it = channel_subs_.find(std::string(args[1]));
                if (it != channel_subs_.end()) {
                    receivers.reserve(it->second.size());
                    for (uint64_t sub_id : it->second) {
                        auto cit = clients_.find(sub_id);
                        if (cit != clients_.end()) receivers.push_back(cit->second);
                    }
                }
            }
            if (!receivers.empty()) {
                std::string msg_r3, msg_r2;
                msg_r3.append(">3\r\n");
                RespWriter::append_bulk(msg_r3, "message");
                RespWriter::append_bulk(msg_r3, args[1]);
                RespWriter::append_bulk(msg_r3, args[2]);
                msg_r2.append("*3\r\n");
                RespWriter::append_bulk(msg_r2, "message");
                RespWriter::append_bulk(msg_r2, args[1]);
                RespWriter::append_bulk(msg_r2, args[2]);
                for (const auto& mb : receivers) {
                    mb->enqueue_push(mb->resp3.load(std::memory_order_relaxed) ? msg_r3 : msg_r2);
                }
            }
            RespWriter::append_int(out, static_cast<int64_t>(receivers.size()));
            return true;
        }

        // ---- STRING COMMANDS ----
        if (cmd == "GET") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments for 'get' command"); return true; }
            bool wt = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                OptLock lk(shards_[sid]->mtx, !(cfg_.single_threaded && cfg_.num_shards == 1));
                shards_[sid]->shard.get_string_into_resp(args[1], sess.resp3, out, wt);
            }
            if (wt) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else track_key_read(args[1], cid);
            return true;
        }

        if (cmd == "SET") {
            if (args.size() < 3) { RespWriter::append_error(out, "ERR wrong number of arguments for 'set' command"); return true; }
            SetOptions opts;
            for (size_t i = 3; i < args.size(); ++i) {
                char opt_b[16];
                std::string_view opt = to_upper_cmd(args[i], opt_b, sizeof(opt_b));
                if (opt == "NX") {
                    if (opts.mode == SetMode::XX) { RespWriter::append_error(out, "ERR syntax error"); return true; }
                    opts.mode = SetMode::NX;
                } else if (opt == "XX") {
                    if (opts.mode == SetMode::NX) { RespWriter::append_error(out, "ERR syntax error"); return true; }
                    opts.mode = SetMode::XX;
                } else if (opt == "KEEPTTL") {
                    opts.keep_ttl = true;
                } else if (opt == "GET") {
                    opts.return_old = true;
                } else if (opt == "EX" || opt == "PX" || opt == "EXAT" || opt == "PXAT") {
                    if (i + 1 >= args.size()) { RespWriter::append_error(out, "ERR syntax error"); return true; }
                    int64_t v = 0;
                    if (!parse_int64(args[++i], v) || v <= 0) {
                        RespWriter::append_error(out, "ERR invalid expire time in 'set' command");
                        return true;
                    }
                    if (opt == "EX") opts.ttl_ms = v * 1000LL;
                    else if (opt == "PX") opts.ttl_ms = v;
                    else if (opt == "EXAT") {
                        int64_t now_s = static_cast<int64_t>(wall_sec());
                        opts.ttl_ms = (v > now_s) ? (v - now_s) * 1000LL : 0;
                    } else {
                        int64_t now_m = static_cast<int64_t>(wall_ms());
                        opts.ttl_ms = (v > now_m) ? (v - now_m) : 0;
                    }
                } else {
                    RespWriter::append_error(out, "ERR syntax error");
                    return true;
                }
            }
            SetResult res;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                OptLock lk(shards_[sid]->mtx, !(cfg_.single_threaded && cfg_.num_shards == 1));
                res = shards_[sid]->shard.set_string(args[1], args[2], opts);
            }
            if (res.ok) notify_key_mutation(args[1], cid);
            if (opts.return_old) {
                if (res.old_value) RespWriter::append_bulk(out, *res.old_value);
                else RespWriter::append_null_bulk(out, sess.resp3);
            } else {
                if (res.ok) RespWriter::append_ok(out);
                else RespWriter::append_null_bulk(out, sess.resp3);
            }
            return true;
        }

        if (cmd == "SETEX" || cmd == "PSETEX") {
            if (args.size() != 4) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t t = 0;
            if (!parse_int64(args[2], t) || t <= 0) { RespWriter::append_error(out, "ERR invalid expire time"); return true; }
            SetOptions opts;
            opts.ttl_ms = (cmd == "SETEX") ? t * 1000LL : t;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                shards_[sid]->shard.set_string(args[1], args[3], opts);
            }
            notify_key_mutation(args[1], cid);
            RespWriter::append_ok(out);
            return true;
        }

        if (cmd == "SETNX") {
            if (args.size() != 3) { RespWriter::append_error(out, "ERR wrong number of arguments for 'setnx' command"); return true; }
            SetOptions opts;
            opts.mode = SetMode::NX;
            SetResult res;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                res = shards_[sid]->shard.set_string(args[1], args[2], opts);
            }
            if (res.ok) notify_key_mutation(args[1], cid);
            RespWriter::append_int(out, res.ok ? 1 : 0);
            return true;
        }

        if (cmd == "MGET") {
            if (args.size() < 2) { RespWriter::append_error(out, "ERR wrong number of arguments for 'mget' command"); return true; }
            RespWriter::append_array_hdr(out, args.size() - 1);
            for (size_t i = 1; i < args.size(); ++i) {
                std::optional<std::string> v;
                bool wt = false;
                {
                    uint32_t sid = shard_for_key(args[i], cfg_.num_shards);
                    std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                    shards_[sid]->shard.get_string(args[i], v, wt);
                }
                if (!wt) track_key_read(args[i], cid);
                if (wt || !v) RespWriter::append_null_bulk(out, sess.resp3);
                else RespWriter::append_bulk(out, *v);
            }
            return true;
        }

        if (cmd == "MSET") {
            if (args.size() < 3 || (args.size() % 2) == 0) {
                RespWriter::append_error(out, "ERR wrong number of arguments for 'mset' command");
                return true;
            }
            for (size_t i = 1; i < args.size(); i += 2) {
                {
                    uint32_t sid = shard_for_key(args[i], cfg_.num_shards);
                    std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                    shards_[sid]->shard.set_string(args[i], args[i + 1]);
                }
                notify_key_mutation(args[i], cid);
            }
            RespWriter::append_ok(out);
            return true;
        }

        if (cmd == "APPEND") {
            if (args.size() != 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            size_t nl = 0; bool wt = false; bool ok = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                ok = shards_[sid]->shard.append_string(args[1], args[2], nl, wt);
            }
            if (!ok && wt) {
                RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            } else {
                notify_key_mutation(args[1], cid);
                RespWriter::append_int(out, static_cast<int64_t>(nl));
            }
            return true;
        }

        if (cmd == "STRLEN") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            std::optional<std::string> v; bool wt = false;
            shards_[sid]->shard.get_string(args[1], v, wt);
            if (wt) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else RespWriter::append_int(out, v ? static_cast<int64_t>(v->size()) : 0);
            return true;
        }

        if (cmd == "INCR" || cmd == "DECR" || cmd == "INCRBY" || cmd == "DECRBY") {
            int64_t delta = 1;
            if (cmd == "DECR") {
                if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
                delta = -1;
            } else if (cmd == "INCR") {
                if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            } else {
                if (args.size() != 3 || !parse_int64(args[2], delta)) {
                    RespWriter::append_error(out, "ERR value is not an integer or out of range");
                    return true;
                }
                if (cmd == "DECRBY") delta = -delta;
            }
            int64_t nv = 0; bool wt = false, ni = false; bool ok = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                ok = shards_[sid]->shard.incr_by(args[1], delta, nv, wt, ni);
            }
            if (!ok) {
                if (wt) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
                else RespWriter::append_error(out, "ERR value is not an integer or out of range");
            } else {
                notify_key_mutation(args[1], cid);
                RespWriter::append_int(out, nv);
            }
            return true;
        }

        if (cmd == "GETDEL") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            std::optional<std::string> v; bool wt = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                shards_[sid]->shard.get_string(args[1], v, wt);
                if (!wt && v) shards_[sid]->shard.del_key(args[1]);
            }
            if (wt) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else if (!v) RespWriter::append_null_bulk(out, sess.resp3);
            else {
                notify_key_mutation(args[1], cid);
                RespWriter::append_bulk(out, *v);
            }
            return true;
        }

        // ---- KEYS / TTL ----
        if (cmd == "DEL" || cmd == "UNLINK") {
            if (args.size() < 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t count = 0;
            for (size_t i = 1; i < args.size(); ++i) {
                bool deleted = false;
                {
                    uint32_t sid = shard_for_key(args[i], cfg_.num_shards);
                    std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                    deleted = shards_[sid]->shard.del_key(args[i]);
                }
                if (deleted) {
                    ++count;
                    notify_key_mutation(args[i], cid);
                }
            }
            RespWriter::append_int(out, count);
            return true;
        }

        if (cmd == "EXISTS") {
            if (args.size() < 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t count = 0;
            for (size_t i = 1; i < args.size(); ++i) {
                uint32_t sid = shard_for_key(args[i], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                if (shards_[sid]->shard.exists_key(args[i])) ++count;
            }
            RespWriter::append_int(out, count);
            return true;
        }

        if (cmd == "TYPE") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            auto t = shards_[sid]->shard.key_type(args[1]);
            RespWriter::append_simple(out, t ? value_type_name(*t) : "none");
            return true;
        }

        if (cmd == "TTL" || cmd == "PTTL") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            int64_t r = (cmd == "TTL") ? shards_[sid]->shard.ttl_key(args[1]) : shards_[sid]->shard.pttl_key(args[1]);
            RespWriter::append_int(out, r);
            return true;
        }

        if (cmd == "EXPIRE" || cmd == "PEXPIRE") {
            if (args.size() != 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t t = 0;
            if (!parse_int64(args[2], t)) { RespWriter::append_error(out, "ERR value is not an integer"); return true; }
            int64_t ms = (cmd == "EXPIRE") ? t * 1000LL : t;
            bool ok = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                ok = shards_[sid]->shard.expire_key(args[1], ms);
            }
            if (ok && ms <= 0) notify_key_mutation(args[1], cid);
            RespWriter::append_int(out, ok ? 1 : 0);
            return true;
        }

        if (cmd == "PERSIST") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            RespWriter::append_int(out, shards_[sid]->shard.persist_key(args[1]) ? 1 : 0);
            return true;
        }

        if (cmd == "DBSIZE") {
            RespWriter::append_int(out, static_cast<int64_t>(dbsize()));
            return true;
        }

        if (cmd == "FLUSHDB" || cmd == "FLUSHALL") {
            for (auto& s : shards_) {
                std::lock_guard<std::mutex> lk(s->mtx);
                s->shard.flush();
            }
            RespWriter::append_ok(out);
            return true;
        }

        if (cmd == "SAVE" || cmd == "BGSAVE") {
            if (cfg_.data_dir.empty()) {
                RespWriter::append_error(out, "ERR persistence not configured (--data-dir required)");
            } else if (save_all()) {
                RespWriter::append_ok(out);
            } else {
                RespWriter::append_error(out, "ERR failed to save snapshot");
            }
            return true;
        }

        if (cmd == "SCAN") {
            if (args.size() < 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint64_t full_cursor = 0;
            if (!parse_u64(args[1], full_cursor)) { RespWriter::append_error(out, "ERR invalid cursor"); return true; }
            size_t count = 10;
            std::string_view match_pat;
            for (size_t i = 2; i + 1 < args.size(); i += 2) {
                char o[16];
                auto opt = to_upper_cmd(args[i], o, sizeof(o));
                if (opt == "COUNT") {
                    int64_t c = 10;
                    if (parse_int64(args[i + 1], c) && c > 0) count = static_cast<size_t>(c);
                } else if (opt == "MATCH") {
                    match_pat = args[i + 1];
                }
            }
            uint32_t shard_idx = static_cast<uint32_t>(full_cursor % cfg_.num_shards);
            size_t local_cur = static_cast<size_t>(full_cursor / cfg_.num_shards);
            std::vector<std::string> keys;
            size_t next_local = 0;
            {
                std::lock_guard<std::mutex> lk(shards_[shard_idx]->mtx);
                auto [nc, ks] = shards_[shard_idx]->shard.scan(local_cur, count);
                next_local = nc;
                keys = std::move(ks);
            }
            uint64_t next_full = 0;
            if (next_local != 0) {
                next_full = static_cast<uint64_t>(next_local) * cfg_.num_shards + shard_idx;
            } else if (shard_idx + 1 < cfg_.num_shards) {
                next_full = shard_idx + 1;
            }

            std::vector<std::string> filtered;
            for (auto& k : keys) {
                if (match_pat.empty() || glob_match(match_pat, k)) filtered.push_back(std::move(k));
            }
            RespWriter::append_array_hdr(out, 2);
            RespWriter::append_bulk(out, std::to_string(next_full));
            RespWriter::append_array_hdr(out, filtered.size());
            for (const auto& k : filtered) RespWriter::append_bulk(out, k);
            return true;
        }

        if (cmd == "INFO") {
            size_t keys_total = 0, mem_total = 0, arena_total = 0;
            uint64_t gets = 0, sets = 0, hits = 0, misses = 0, exp = 0, evict = 0;
            for (const auto& s : shards_) {
                std::lock_guard<std::mutex> lk(s->mtx);
                keys_total += s->shard.key_count();
                mem_total += s->shard.memory_bytes();
                arena_total += s->shard.arena_bytes();
                const auto& st = s->shard.stats();
                gets += st.ops_get; sets += st.ops_set;
                hits += st.hits; misses += st.misses;
                exp += st.expired_keys; evict += st.evicted_keys;
            }
            std::string info;
            info += "# Server\r\n0xnb_kv_version:1.0.0\r\nos:Linux\r\n";
            info += "simd:" + std::string(OXNB_KV_HAS_AVX2 ? "avx2" : "scalar") + "\r\n";
            info += "shards:" + std::to_string(cfg_.num_shards) + "\r\n";
            info += "# Memory\r\nused_memory:" + std::to_string(mem_total) + "\r\n";
            info += "used_memory_arena:" + std::to_string(arena_total) + "\r\n";
            info += "bytes_per_key:" + (keys_total ? std::to_string(mem_total / keys_total) : "0") + "\r\n";
            info += "# Stats\r\nkeyspace_hits:" + std::to_string(hits) + "\r\n";
            info += "keyspace_misses:" + std::to_string(misses) + "\r\n";
            info += "expired_keys:" + std::to_string(exp) + "\r\n";
            info += "evicted_keys:" + std::to_string(evict) + "\r\n";
            info += "total_commands_processed:" + std::to_string(gets + sets) + "\r\n";
            info += "# Keyspace\r\ndb0:keys=" + std::to_string(keys_total) + "\r\n";
            RespWriter::append_bulk(out, info);
            return true;
        }

        // ---- HASH COMMANDS (including Redis 8.0 Per-Field Hash TTL) ----
        if (cmd == "HSET") {
            if (args.size() < 4 || (args.size() % 2) != 0) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t added = 0; bool wt = false; bool ok = true;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                for (size_t i = 2; i < args.size(); i += 2) {
                    bool cr = false;
                    if (!shards_[sid]->shard.hset(args[1], args[i], args[i + 1], cr, wt)) {
                        ok = false; break;
                    }
                    if (cr) ++added;
                }
            }
            if (!ok) {
                RespWriter::append_error(out, wt ? "WRONGTYPE Operation against a key holding the wrong kind of value" : "ERR out of memory");
            } else {
                notify_key_mutation(args[1], cid);
                RespWriter::append_int(out, added);
            }
            return true;
        }
        if (cmd == "HGET") {
            if (args.size() != 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            std::optional<std::string> v; bool wt = false;
            if (!shards_[sid]->shard.hget(args[1], args[2], v, wt)) {
                RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            } else if (!v) RespWriter::append_null_bulk(out, sess.resp3);
            else RespWriter::append_bulk(out, *v);
            return true;
        }
        if (cmd == "HEXISTS") {
            if (args.size() != 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            bool ex = false, wt = false;
            if (!shards_[sid]->shard.hexists(args[1], args[2], ex, wt)) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else RespWriter::append_int(out, ex ? 1 : 0);
            return true;
        }
        if (cmd == "HINCRBY") {
            if (args.size() != 4) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t delta = 0;
            if (!parse_int64(args[3], delta)) { RespWriter::append_error(out, "ERR value is not an integer"); return true; }
            int64_t nv = 0; bool wt = false, ni = false, ok = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                ok = shards_[sid]->shard.hincrby(args[1], args[2], delta, nv, wt, ni);
            }
            if (!ok) RespWriter::append_error(out, wt ? "WRONGTYPE Operation against a key holding the wrong kind of value" : "ERR hash value is not an integer");
            else {
                notify_key_mutation(args[1], cid);
                RespWriter::append_int(out, nv);
            }
            return true;
        }
        if (cmd == "HDEL") {
            if (args.size() < 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t cnt = 0; bool wt = false, ok = true;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                for (size_t i = 2; i < args.size(); ++i) {
                    bool d = false;
                    if (!shards_[sid]->shard.hdel(args[1], args[i], d, wt)) { ok = false; break; }
                    if (d) ++cnt;
                }
            }
            if (!ok) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else {
                if (cnt > 0) notify_key_mutation(args[1], cid);
                RespWriter::append_int(out, cnt);
            }
            return true;
        }
        if (cmd == "HLEN") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            size_t n = 0; bool wt = false;
            if (!shards_[sid]->shard.hlen(args[1], n, wt)) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else RespWriter::append_int(out, static_cast<int64_t>(n));
            return true;
        }
        if (cmd == "HKEYS" || cmd == "HVALS") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            std::vector<std::string> items; bool wt = false;
            if (!shards_[sid]->shard.hkeys_or_vals(args[1], cmd == "HKEYS", items, wt)) {
                RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            } else {
                RespWriter::append_array_hdr(out, items.size());
                for (const auto& s : items) RespWriter::append_bulk(out, s);
            }
            return true;
        }
        if (cmd == "HGETALL") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            std::vector<std::pair<std::string, std::string>> items; bool wt = false;
            if (!shards_[sid]->shard.hgetall(args[1], items, wt)) {
                RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            } else {
                RespWriter::append_array_hdr(out, items.size() * 2);
                for (const auto& [fk, fv] : items) {
                    RespWriter::append_bulk(out, fk);
                    RespWriter::append_bulk(out, fv);
                }
            }
            return true;
        }
        // Redis 8.0 Per-Field Hash TTL: HEXPIRE/HPEXPIRE key ttl FIELDS num f1... | HTTL/HPTTL/HPERSIST key FIELDS num f1...
        if (cmd == "HEXPIRE" || cmd == "HPEXPIRE" || cmd == "HTTL" || cmd == "HPTTL" || cmd == "HPERSIST") {
            bool is_set_ttl = (cmd == "HEXPIRE" || cmd == "HPEXPIRE");
            size_t kw_idx = is_set_ttl ? 3 : 2;
            if (args.size() < kw_idx + 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t ttl_val = 0;
            if (is_set_ttl && !parse_int64(args[2], ttl_val)) {
                RespWriter::append_error(out, "ERR value is not an integer"); return true;
            }
            char kw_b[16];
            if (to_upper_cmd(args[kw_idx], kw_b, sizeof(kw_b)) != "FIELDS") {
                RespWriter::append_error(out, "ERR mandatory FIELDS argument missing"); return true;
            }
            int64_t nf = 0;
            if (!parse_int64(args[kw_idx + 1], nf) || nf <= 0 ||
                args.size() != kw_idx + 2 + static_cast<size_t>(nf)) {
                RespWriter::append_error(out, "ERR invalid number of fields"); return true;
            }
            std::vector<std::string_view> fviews(args.begin() + static_cast<std::ptrdiff_t>(kw_idx + 2), args.end());
            std::vector<int64_t> res; bool wt = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                if (cmd == "HTTL" || cmd == "HPTTL") {
                    shards_[sid]->shard.httl_fields(args[1], fviews, cmd == "HPTTL", res, wt);
                } else {
                    int64_t ms = (cmd == "HEXPIRE") ? ttl_val * 1000LL : ttl_val;
                    shards_[sid]->shard.hexpire_fields(args[1], fviews, ms, cmd == "HPERSIST", res, wt);
                }
            }
            if (wt) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else {
                RespWriter::append_array_hdr(out, res.size());
                for (int64_t v : res) RespWriter::append_int(out, v);
            }
            return true;
        }

        // ---- LIST COMMANDS ----
        if (cmd == "LPUSH" || cmd == "RPUSH") {
            if (args.size() < 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            bool left = (cmd == "LPUSH");
            size_t nl = 0; bool wt = false, ok = true;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                for (size_t i = 2; i < args.size(); ++i) {
                    if (!shards_[sid]->shard.lpush_rpush(args[1], args[i], left, nl, wt)) { ok = false; break; }
                }
            }
            if (!ok) RespWriter::append_error(out, wt ? "WRONGTYPE Operation against a key holding the wrong kind of value" : "ERR out of memory");
            else {
                notify_key_mutation(args[1], cid);
                RespWriter::append_int(out, static_cast<int64_t>(nl));
            }
            return true;
        }
        if (cmd == "LPOP" || cmd == "RPOP") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            bool left = (cmd == "LPOP");
            std::optional<std::string> v; bool wt = false, ok = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                ok = shards_[sid]->shard.lpop_rpop(args[1], left, v, wt);
            }
            if (!ok) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else if (!v) RespWriter::append_null_bulk(out, sess.resp3);
            else {
                notify_key_mutation(args[1], cid);
                RespWriter::append_bulk(out, *v);
            }
            return true;
        }
        if (cmd == "LINDEX") {
            if (args.size() != 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t idx = 0;
            if (!parse_int64(args[2], idx)) { RespWriter::append_error(out, "ERR value is not an integer"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            std::optional<std::string> v; bool wt = false;
            if (!shards_[sid]->shard.lindex(args[1], idx, v, wt)) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else if (!v) RespWriter::append_null_bulk(out, sess.resp3);
            else RespWriter::append_bulk(out, *v);
            return true;
        }
        if (cmd == "LLEN") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            size_t n = 0; bool wt = false;
            if (!shards_[sid]->shard.llen(args[1], n, wt)) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else RespWriter::append_int(out, static_cast<int64_t>(n));
            return true;
        }
        if (cmd == "LRANGE") {
            if (args.size() != 4) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t s = 0, e = 0;
            if (!parse_int64(args[2], s) || !parse_int64(args[3], e)) { RespWriter::append_error(out, "ERR value is not an integer"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            std::vector<std::string> items; bool wt = false;
            if (!shards_[sid]->shard.lrange(args[1], s, e, items, wt)) {
                RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            } else {
                RespWriter::append_array_hdr(out, items.size());
                for (const auto& it : items) RespWriter::append_bulk(out, it);
            }
            return true;
        }

        // ---- SET COMMANDS ----
        if (cmd == "SADD") {
            if (args.size() < 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t added = 0; bool wt = false, ok = true;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                for (size_t i = 2; i < args.size(); ++i) {
                    bool ad = false;
                    if (!shards_[sid]->shard.sadd(args[1], args[i], ad, wt)) { ok = false; break; }
                    if (ad) ++added;
                }
            }
            if (!ok) RespWriter::append_error(out, wt ? "WRONGTYPE Operation against a key holding the wrong kind of value" : "ERR out of memory");
            else {
                if (added > 0) notify_key_mutation(args[1], cid);
                RespWriter::append_int(out, added);
            }
            return true;
        }
        if (cmd == "SREM") {
            if (args.size() < 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t rem = 0; bool wt = false, ok = true;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                for (size_t i = 2; i < args.size(); ++i) {
                    bool r = false;
                    if (!shards_[sid]->shard.srem(args[1], args[i], r, wt)) { ok = false; break; }
                    if (r) ++rem;
                }
            }
            if (!ok) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else {
                if (rem > 0) notify_key_mutation(args[1], cid);
                RespWriter::append_int(out, rem);
            }
            return true;
        }
        if (cmd == "SISMEMBER") {
            if (args.size() != 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            bool im = false, wt = false;
            if (!shards_[sid]->shard.sismember(args[1], args[2], im, wt)) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else RespWriter::append_int(out, im ? 1 : 0);
            return true;
        }
        if (cmd == "SCARD") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            size_t n = 0; bool wt = false;
            if (!shards_[sid]->shard.scard(args[1], n, wt)) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else RespWriter::append_int(out, static_cast<int64_t>(n));
            return true;
        }
        if (cmd == "SMEMBERS") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            std::vector<std::string> mems; bool wt = false;
            if (!shards_[sid]->shard.smembers(args[1], mems, wt)) {
                RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            } else {
                RespWriter::append_array_hdr(out, mems.size());
                for (const auto& m : mems) RespWriter::append_bulk(out, m);
            }
            return true;
        }

        // ---- ZSET COMMANDS ----
        if (cmd == "ZADD") {
            if (args.size() < 4 || (args.size() % 2) != 0) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t added = 0; bool wt = false, ok = true;
            for (size_t i = 2; i < args.size(); i += 2) {
                double sc = 0;
                if (!parse_double(args[i], sc)) { RespWriter::append_error(out, "ERR value is not a valid float"); return true; }
            }
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                for (size_t i = 2; i < args.size(); i += 2) {
                    double sc = 0;
                    parse_double(args[i], sc);
                    bool ad = false;
                    if (!shards_[sid]->shard.zadd(args[1], sc, args[i + 1], ad, wt)) { ok = false; break; }
                    if (ad) ++added;
                }
            }
            if (!ok) RespWriter::append_error(out, wt ? "WRONGTYPE Operation against a key holding the wrong kind of value" : "ERR out of memory");
            else {
                notify_key_mutation(args[1], cid);
                RespWriter::append_int(out, added);
            }
            return true;
        }
        if (cmd == "ZINCRBY") {
            if (args.size() != 4) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            double delta = 0;
            if (!parse_double(args[2], delta)) { RespWriter::append_error(out, "ERR value is not a valid float"); return true; }
            double ns = 0; bool wt = false, ok = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                ok = shards_[sid]->shard.zincrby(args[1], delta, args[3], ns, wt);
            }
            if (!ok) RespWriter::append_error(out, wt ? "WRONGTYPE Operation against a key holding the wrong kind of value" : "ERR resulting score is not a number");
            else {
                notify_key_mutation(args[1], cid);
                RespWriter::append_bulk(out, format_double(ns));
            }
            return true;
        }
        if (cmd == "ZRANK" || cmd == "ZREVRANK") {
            if (args.size() != 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            std::optional<int64_t> rk; bool wt = false;
            if (!shards_[sid]->shard.zrank(args[1], args[2], cmd == "ZREVRANK", rk, wt)) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else if (!rk) RespWriter::append_null_bulk(out, sess.resp3);
            else RespWriter::append_int(out, *rk);
            return true;
        }
        if (cmd == "ZREM") {
            if (args.size() < 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t rem = 0; bool wt = false, ok = true;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                for (size_t i = 2; i < args.size(); ++i) {
                    bool r = false;
                    if (!shards_[sid]->shard.zrem(args[1], args[i], r, wt)) { ok = false; break; }
                    if (r) ++rem;
                }
            }
            if (!ok) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else {
                if (rem > 0) notify_key_mutation(args[1], cid);
                RespWriter::append_int(out, rem);
            }
            return true;
        }
        if (cmd == "ZSCORE") {
            if (args.size() != 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            std::optional<double> sc; bool wt = false;
            if (!shards_[sid]->shard.zscore(args[1], args[2], sc, wt)) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else if (!sc) RespWriter::append_null_bulk(out, sess.resp3);
            else RespWriter::append_bulk(out, format_double(*sc));
            return true;
        }
        if (cmd == "ZCARD") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            size_t n = 0; bool wt = false;
            if (!shards_[sid]->shard.zcard(args[1], n, wt)) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else RespWriter::append_int(out, static_cast<int64_t>(n));
            return true;
        }
        if (cmd == "ZRANGE" || cmd == "ZREVRANGE") {
            if (args.size() < 4 || args.size() > 5) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t s = 0, e = 0;
            if (!parse_int64(args[2], s) || !parse_int64(args[3], e)) { RespWriter::append_error(out, "ERR value is not an integer"); return true; }
            bool with_scores = false;
            if (args.size() == 5) {
                char o[16];
                if (to_upper_cmd(args[4], o, sizeof(o)) == "WITHSCORES") with_scores = true;
                else { RespWriter::append_error(out, "ERR syntax error"); return true; }
            }
            bool rev = (cmd == "ZREVRANGE");
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            std::vector<std::pair<std::string, double>> items; bool wt = false;
            if (!shards_[sid]->shard.zrange(args[1], s, e, rev, with_scores, items, wt)) {
                RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            } else {
                RespWriter::append_array_hdr(out, with_scores ? items.size() * 2 : items.size());
                for (const auto& [m, sc] : items) {
                    RespWriter::append_bulk(out, m);
                    if (with_scores) RespWriter::append_bulk(out, format_double(sc));
                }
            }
            return true;
        }

        // ---- ACL COMMANDS ----
        if (cmd == "ACL") {
            if (args.size() < 2) { RespWriter::append_error(out, "ERR wrong number of arguments for 'acl' command"); return true; }
            char sub_b[16];
            std::string_view sub = to_upper_cmd(args[1], sub_b, sizeof(sub_b));
            if (sub == "WHOAMI") {
                RespWriter::append_bulk(out, sess.username);
                return true;
            }
            if (sub == "USERS") {
                auto us = acl_.list_users();
                RespWriter::append_array_hdr(out, us.size());
                for (const auto& u : us) RespWriter::append_bulk(out, u);
                return true;
            }
            if (sub == "LIST") {
                auto ls = acl_.describe_users();
                RespWriter::append_array_hdr(out, ls.size());
                for (const auto& l : ls) RespWriter::append_bulk(out, l);
                return true;
            }
            if (sub == "SETUSER") {
                if (args.size() < 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
                std::vector<std::string_view> rules(args.begin() + 3, args.end());
                std::string err;
                if (!acl_.set_user(args[2], rules, err)) RespWriter::append_error(out, err);
                else RespWriter::append_ok(out);
                return true;
            }
            if (sub == "DELUSER") {
                if (args.size() < 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
                std::vector<std::string_view> names(args.begin() + 2, args.end());
                std::string err;
                size_t n = acl_.del_users(names, err);
                if (!err.empty()) RespWriter::append_error(out, err);
                else RespWriter::append_int(out, static_cast<int64_t>(n));
                return true;
            }
            RespWriter::append_error(out, "ERR unknown ACL subcommand");
            return true;
        }

        // ---- REPLICATION COMMANDS (ROLE, REPLSYNC) ----
        if (cmd == "ROLE") {
            if (cfg_.is_replica) {
                RespWriter::append_array_hdr(out, 4);
                RespWriter::append_bulk(out, "slave");
                RespWriter::append_bulk(out, cfg_.replica_host);
                RespWriter::append_int(out, cfg_.replica_port);
                RespWriter::append_bulk(out, "connected");
            } else {
                size_t rcnt = 0;
                { std::lock_guard<std::mutex> lk(broker_mtx_); rcnt = replica_clients_.size(); }
                RespWriter::append_array_hdr(out, 2);
                RespWriter::append_bulk(out, "master");
                RespWriter::append_int(out, static_cast<int64_t>(rcnt));
            }
            return true;
        }
        if (cmd == "REPLSYNC" || cmd == "PSYNC") {
            if (!sess.mailbox) {
                RespWriter::append_error(out, "ERR REPLSYNC/PSYNC requires server connection");
                return true;
            }
            std::string_view req_id = (args.size() >= 3) ? args[1] : std::string_view{};
            uint64_t req_off = 0;
            bool has_off = (args.size() >= 3) && parse_u64(args[2], req_off);

            bool partial_ok = false;
            std::string delta_bytes;
            uint64_t cur_off = 0;
            {
                std::lock_guard<std::mutex> lk(broker_mtx_);
                if (repl_backlog_.empty() && cfg_.repl_backlog_bytes > 0) {
                    repl_backlog_.resize(cfg_.repl_backlog_bytes);
                    repl_backlog_active_.store(true, std::memory_order_release);
                }
                replica_clients_.insert(cid);
                sync_broker_atomics_locked();
                cur_off = repl_offset_;
                if (has_off && req_id == repl_id_) {
                    partial_ok = read_repl_backlog_locked(req_off, delta_bytes);
                }
            }
            if (partial_ok) {
                RespWriter::append_simple(out, "CONTINUE " + repl_id_ + " " + std::to_string(cur_off));
                out.append(delta_bytes);
            } else {
                RespWriter::append_simple(out, "FULLRESYNC " + repl_id_ + " " + std::to_string(cur_off));
                dump_full_sync_resp(out);
            }
            return true;
        }

        // ---- GEOSPATIAL COMMANDS (52-bit WGS84 Geohash on ZSet) ----
        if (cmd == "GEOADD") {
            if (args.size() < 5 || ((args.size() - 2) % 3) != 0) {
                RespWriter::append_error(out, "ERR wrong number of arguments for 'geoadd' command");
                return true;
            }
            int64_t added_cnt = 0;
            bool wt = false, ok = true;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                for (size_t i = 2; i < args.size(); i += 3) {
                    double lon = 0, lat = 0;
                    if (!parse_double(args[i], lon) || !parse_double(args[i + 1], lat) || !GeoCodec::valid_coords(lon, lat)) {
                        RespWriter::append_error(out, "ERR invalid longitude,latitude pair");
                        return true;
                    }
                    double score = static_cast<double>(GeoCodec::encode_52bit(lon, lat));
                    bool ad = false;
                    if (!shards_[sid]->shard.zadd(args[1], score, args[i + 2], ad, wt)) { ok = false; break; }
                    if (ad) ++added_cnt;
                }
            }
            if (!ok) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else {
                if (added_cnt > 0) notify_key_mutation(args[1], cid);
                RespWriter::append_int(out, added_cnt);
            }
            return true;
        }
        if (cmd == "GEOPOS") {
            if (args.size() < 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            RespWriter::append_array_hdr(out, args.size() - 2);
            for (size_t i = 2; i < args.size(); ++i) {
                std::optional<double> sc; bool wt = false;
                if (!shards_[sid]->shard.zscore(args[1], args[i], sc, wt)) {
                    out.clear();
                    RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
                    return true;
                }
                if (!sc) {
                    RespWriter::append_null_bulk(out, sess.resp3);
                } else {
                    double lon = 0, lat = 0;
                    GeoCodec::decode_52bit(static_cast<uint64_t>(*sc), lon, lat);
                    RespWriter::append_array_hdr(out, 2);
                    RespWriter::append_bulk(out, format_double(lon));
                    RespWriter::append_bulk(out, format_double(lat));
                }
            }
            return true;
        }
        if (cmd == "GEODIST") {
            if (args.size() < 4 || args.size() > 5) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            double factor = 1.0;
            if (args.size() == 5 && !GeoCodec::unit_to_meters(args[4], factor)) {
                RespWriter::append_error(out, "ERR unsupported unit provided. please use M, KM, FT, MI");
                return true;
            }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            std::optional<double> s1, s2; bool wt = false;
            if (!shards_[sid]->shard.zscore(args[1], args[2], s1, wt) ||
                !shards_[sid]->shard.zscore(args[1], args[3], s2, wt)) {
                RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
                return true;
            }
            if (!s1 || !s2) { RespWriter::append_null_bulk(out, sess.resp3); return true; }
            double lon1 = 0, lat1 = 0, lon2 = 0, lat2 = 0;
            GeoCodec::decode_52bit(static_cast<uint64_t>(*s1), lon1, lat1);
            GeoCodec::decode_52bit(static_cast<uint64_t>(*s2), lon2, lat2);
            double dist = GeoCodec::haversine_meters(lon1, lat1, lon2, lat2) / factor;
            RespWriter::append_bulk(out, format_double(dist));
            return true;
        }
        if (cmd == "GEOSEARCH") {
            // GEOSEARCH key FROMLONLAT lon lat BYRADIUS radius m|km|mi|ft [ASC|DESC] [COUNT n] [WITHDIST]
            if (args.size() < 8) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            double clon = 0, clat = 0, rad = 0, factor = 1.0;
            bool desc = false, with_dist = false;
            size_t count = 0;
            for (size_t i = 2; i < args.size(); ++i) {
                char o[16]; auto tok = to_upper_cmd(args[i], o, sizeof(o));
                if (tok == "FROMLONLAT" && i + 2 < args.size()) {
                    if (!parse_double(args[i + 1], clon) || !parse_double(args[i + 2], clat) || !GeoCodec::valid_coords(clon, clat)) {
                        RespWriter::append_error(out, "ERR invalid coordinates"); return true;
                    }
                    i += 2;
                } else if (tok == "BYRADIUS" && i + 2 < args.size()) {
                    if (!parse_double(args[i + 1], rad) || rad < 0 || !GeoCodec::unit_to_meters(args[i + 2], factor)) {
                        RespWriter::append_error(out, "ERR invalid radius or unit"); return true;
                    }
                    i += 2;
                } else if (tok == "ASC") { desc = false; }
                else if (tok == "DESC") { desc = true; }
                else if (tok == "WITHDIST") { with_dist = true; }
                else if (tok == "COUNT" && i + 1 < args.size()) {
                    uint64_t c = 0; if (!parse_u64(args[++i], c)) { RespWriter::append_error(out, "ERR invalid COUNT"); return true; }
                    count = static_cast<size_t>(c);
                }
            }
            double max_m = rad * factor;
            std::vector<std::pair<std::string, double>> all_items; bool wt = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                if (!shards_[sid]->shard.zrange(args[1], 0, -1, false, true, all_items, wt)) {
                    RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
                    return true;
                }
            }
            struct GeoHit { std::string mem; double dist; };
            std::vector<GeoHit> hits;
            for (const auto& [mem, sc] : all_items) {
                double lon = 0, lat = 0;
                GeoCodec::decode_52bit(static_cast<uint64_t>(sc), lon, lat);
                double dm = GeoCodec::haversine_meters(clon, clat, lon, lat);
                if (dm <= max_m) hits.push_back({mem, dm / factor});
            }
            std::sort(hits.begin(), hits.end(), [&](const GeoHit& a, const GeoHit& b) {
                return desc ? (a.dist > b.dist) : (a.dist < b.dist);
            });
            if (count > 0 && hits.size() > count) hits.resize(count);
            RespWriter::append_array_hdr(out, hits.size());
            for (const auto& h : hits) {
                if (with_dist) {
                    RespWriter::append_array_hdr(out, 2);
                    RespWriter::append_bulk(out, h.mem);
                    RespWriter::append_bulk(out, format_double(h.dist));
                } else {
                    RespWriter::append_bulk(out, h.mem);
                }
            }
            return true;
        }

        // ---- STREAM COMMANDS (XADD, XLEN, XRANGE, XREVRANGE, XREAD, XDEL) ----
        if (cmd == "XADD") {
            if (args.size() < 5 || ((args.size() - 3) % 2) != 0) {
                RespWriter::append_error(out, "ERR wrong number of arguments for 'xadd' command");
                return true;
            }
            std::vector<std::pair<std::string_view, std::string_view>> fields;
            fields.reserve((args.size() - 3) / 2);
            for (size_t i = 3; i < args.size(); i += 2) fields.emplace_back(args[i], args[i + 1]);
            StreamId out_id{}; bool wt = false; std::string err;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                if (!shards_[sid]->shard.xadd(args[1], args[2], fields, out_id, wt, err)) {
                    if (wt) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
                    else RespWriter::append_error(out, err.empty() ? "ERR XADD failed" : err);
                    return true;
                }
            }
            notify_key_mutation(args[1], cid);
            RespWriter::append_bulk(out, out_id.to_string());
            return true;
        }
        if (cmd == "XLEN") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
            std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
            size_t n = 0; bool wt = false;
            if (!shards_[sid]->shard.xlen(args[1], n, wt)) RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
            else RespWriter::append_int(out, static_cast<int64_t>(n));
            return true;
        }
        if (cmd == "XRANGE" || cmd == "XREVRANGE") {
            if (args.size() < 4) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            bool rev = (cmd == "XREVRANGE");
            auto parse_bound = [&](std::string_view s, bool is_upper, StreamId& id) -> bool {
                if (s == "-") { id = {0, 0}; return true; }
                if (s == "+") { id = {UINT64_MAX, UINT64_MAX}; return true; }
                return Shard::parse_stream_id(s, id, is_upper);
            };
            StreamId s_id{}, e_id{};
            if (!parse_bound(args[2], rev, s_id) || !parse_bound(args[3], !rev, e_id)) {
                RespWriter::append_error(out, "ERR Invalid stream ID");
                return true;
            }
            size_t count = 0;
            if (args.size() >= 6) {
                char o[16];
                if (to_upper_cmd(args[4], o, sizeof(o)) == "COUNT") {
                    uint64_t c = 0;
                    if (!parse_u64(args[5], c)) { RespWriter::append_error(out, "ERR invalid COUNT"); return true; }
                    count = static_cast<size_t>(c);
                }
            }
            std::vector<StreamEntry> ents; bool wt = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                if (!shards_[sid]->shard.xrange(args[1], s_id, e_id, rev, count, ents, wt)) {
                    RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
                    return true;
                }
            }
            RespWriter::append_array_hdr(out, ents.size());
            for (const auto& e : ents) {
                RespWriter::append_array_hdr(out, 2);
                RespWriter::append_bulk(out, e.id.to_string());
                RespWriter::append_array_hdr(out, e.fields.size() * 2);
                for (const auto& [fk, fv] : e.fields) {
                    RespWriter::append_bulk(out, fk);
                    RespWriter::append_bulk(out, fv);
                }
            }
            return true;
        }
        if (cmd == "XREAD") {
            // XREAD [COUNT n] STREAMS k1 [k2...] id1 [id2...]
            size_t count = 0;
            size_t pos = 1;
            if (pos + 1 < args.size()) {
                char o[16];
                if (to_upper_cmd(args[pos], o, sizeof(o)) == "COUNT") {
                    uint64_t c = 0;
                    if (!parse_u64(args[pos + 1], c)) { RespWriter::append_error(out, "ERR invalid COUNT"); return true; }
                    count = static_cast<size_t>(c);
                    pos += 2;
                }
            }
            if (pos >= args.size()) { RespWriter::append_error(out, "ERR syntax error"); return true; }
            char s_o[16];
            if (to_upper_cmd(args[pos], s_o, sizeof(s_o)) != "STREAMS") {
                RespWriter::append_error(out, "ERR syntax error: expected STREAMS");
                return true;
            }
            ++pos;
            size_t rem = args.size() - pos;
            if (rem < 2 || (rem % 2) != 0) { RespWriter::append_error(out, "ERR Unbalanced XREAD list of streams"); return true; }
            size_t nstreams = rem / 2;
            std::vector<std::pair<std::string_view, std::vector<StreamEntry>>> results;
            for (size_t i = 0; i < nstreams; ++i) {
                std::string_view skey = args[pos + i];
                std::string_view sid_str = args[pos + nstreams + i];
                StreamId after_id{};
                if (sid_str == "0" || sid_str == "0-0") after_id = {0, 0};
                else if (!Shard::parse_stream_id(sid_str, after_id, false)) {
                    RespWriter::append_error(out, "ERR Invalid stream ID"); return true;
                }
                std::vector<StreamEntry> ents; bool wt = false;
                {
                    uint32_t sid = shard_for_key(skey, cfg_.num_shards);
                    std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                    if (!shards_[sid]->shard.xread_after(skey, after_id, count, ents, wt)) {
                        RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
                        return true;
                    }
                }
                if (!ents.empty()) results.emplace_back(skey, std::move(ents));
            }
            if (results.empty()) {
                RespWriter::append_null_bulk(out, sess.resp3);
                return true;
            }
            RespWriter::append_array_hdr(out, results.size());
            for (const auto& [skey, ents] : results) {
                RespWriter::append_array_hdr(out, 2);
                RespWriter::append_bulk(out, skey);
                RespWriter::append_array_hdr(out, ents.size());
                for (const auto& e : ents) {
                    RespWriter::append_array_hdr(out, 2);
                    RespWriter::append_bulk(out, e.id.to_string());
                    RespWriter::append_array_hdr(out, e.fields.size() * 2);
                    for (const auto& [fk, fv] : e.fields) {
                        RespWriter::append_bulk(out, fk);
                        RespWriter::append_bulk(out, fv);
                    }
                }
            }
            return true;
        }
        if (cmd == "XDEL") {
            if (args.size() < 3) { RespWriter::append_error(out, "ERR wrong number of arguments"); return true; }
            int64_t del_cnt = 0; bool wt = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                for (size_t i = 2; i < args.size(); ++i) {
                    StreamId id{};
                    if (!Shard::parse_stream_id(args[i], id, false)) {
                        RespWriter::append_error(out, "ERR Invalid stream ID"); return true;
                    }
                    bool d = false;
                    if (!shards_[sid]->shard.xdel(args[1], id, d, wt)) {
                        RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value");
                        return true;
                    }
                    if (d) ++del_cnt;
                }
            }
            if (del_cnt > 0) notify_key_mutation(args[1], cid);
            RespWriter::append_int(out, del_cnt);
            return true;
        }

        // ---- BITMAPS (SETBIT, GETBIT, BITCOUNT) ----
        if (cmd == "SETBIT") {
            if (args.size() != 4) { RespWriter::append_error(out, "ERR wrong number of arguments for 'setbit' command"); return true; }
            int64_t bit_off = 0, bit_val = 0;
            static constexpr int64_t kMaxBitOffset = 64LL * 1024LL * 1024LL * 8LL; // 64 MiB cap (OOM safe)
            if (!parse_int64(args[2], bit_off) || bit_off < 0 || bit_off >= kMaxBitOffset) {
                RespWriter::append_error(out, "ERR bit offset is not an integer or out of range");
                return true;
            }
            if (!parse_int64(args[3], bit_val) || (bit_val != 0 && bit_val != 1)) {
                RespWriter::append_error(out, "ERR bit is not an integer or out of range");
                return true;
            }
            int64_t old_bit = 0;
            bool wt = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                std::optional<std::string> cur;
                shards_[sid]->shard.get_string(args[1], cur, wt);
                if (!wt) {
                    std::string s = cur ? std::move(*cur) : std::string{};
                    size_t byte_idx = static_cast<size_t>(bit_off >> 3);
                    uint8_t mask = static_cast<uint8_t>(1U << (7U - static_cast<unsigned>(bit_off & 7)));
                    if (byte_idx >= s.size()) s.resize(byte_idx + 1, '\0');
                    old_bit = (static_cast<uint8_t>(s[byte_idx]) & mask) ? 1 : 0;
                    if (bit_val) s[byte_idx] = static_cast<char>(static_cast<uint8_t>(s[byte_idx]) | mask);
                    else         s[byte_idx] = static_cast<char>(static_cast<uint8_t>(s[byte_idx]) & ~mask);
                    SetOptions sopts; sopts.keep_ttl = true;
                    shards_[sid]->shard.set_string(args[1], s, sopts);
                }
            }
            if (wt) { RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value"); return true; }
            notify_key_mutation(args[1], cid);
            RespWriter::append_int(out, old_bit);
            return true;
        }
        if (cmd == "GETBIT") {
            if (args.size() != 3) { RespWriter::append_error(out, "ERR wrong number of arguments for 'getbit' command"); return true; }
            int64_t bit_off = 0;
            if (!parse_int64(args[2], bit_off) || bit_off < 0) {
                RespWriter::append_error(out, "ERR bit offset is not an integer or out of range");
                return true;
            }
            int64_t bit_val = 0;
            bool wt = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                std::optional<std::string> cur;
                shards_[sid]->shard.get_string(args[1], cur, wt);
                if (!wt && cur) {
                    size_t byte_idx = static_cast<size_t>(bit_off >> 3);
                    if (byte_idx < cur->size()) {
                        uint8_t mask = static_cast<uint8_t>(1U << (7U - static_cast<unsigned>(bit_off & 7)));
                        bit_val = (static_cast<uint8_t>((*cur)[byte_idx]) & mask) ? 1 : 0;
                    }
                }
            }
            if (wt) { RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value"); return true; }
            RespWriter::append_int(out, bit_val);
            return true;
        }
        if (cmd == "BITCOUNT") {
            if (args.size() != 2 && args.size() != 4) {
                RespWriter::append_error(out, "ERR wrong number of arguments for 'bitcount' command");
                return true;
            }
            std::optional<std::string> cur;
            bool wt = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                shards_[sid]->shard.get_string(args[1], cur, wt);
            }
            if (wt) { RespWriter::append_error(out, "WRONGTYPE Operation against a key holding the wrong kind of value"); return true; }
            if (!cur || cur->empty()) { RespWriter::append_int(out, 0); return true; }
            int64_t n = static_cast<int64_t>(cur->size());
            int64_t start = 0, end = n - 1;
            if (args.size() == 4) {
                if (!parse_int64(args[2], start) || !parse_int64(args[3], end)) {
                    RespWriter::append_error(out, "ERR value is not an integer or out of range");
                    return true;
                }
                if (start < 0) start += n;
                if (end < 0) end += n;
                if (start < 0) start = 0;
                if (end >= n) end = n - 1;
            }
            int64_t cnt = 0;
            if (start <= end && start < n) {
                for (int64_t i = start; i <= end; ++i) {
                    cnt += __builtin_popcount(static_cast<unsigned>(static_cast<uint8_t>((*cur)[static_cast<size_t>(i)])));
                }
            }
            RespWriter::append_int(out, cnt);
            return true;
        }

        // ---- HYPERLOGLOG (PFADD, PFCOUNT) ----
        if (cmd == "PFADD") {
            if (args.size() < 2) { RespWriter::append_error(out, "ERR wrong number of arguments for 'pfadd' command"); return true; }
            bool changed = false, wt = false, invalid_hll = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                std::optional<std::string> cur;
                shards_[sid]->shard.get_string(args[1], cur, wt);
                if (!wt) {
                    std::string blob;
                    if (!cur) {
                        blob = HyperLogLog::create_empty();
                        changed = true;
                    } else if (!HyperLogLog::is_valid(*cur)) {
                        invalid_hll = true;
                    } else {
                        blob = std::move(*cur);
                    }
                    if (!invalid_hll) {
                        for (size_t i = 2; i < args.size(); ++i) {
                            if (HyperLogLog::add(blob, args[i])) changed = true;
                        }
                        if (changed) {
                            SetOptions sopts; sopts.keep_ttl = true;
                            shards_[sid]->shard.set_string(args[1], blob, sopts);
                        }
                    }
                }
            }
            if (wt || invalid_hll) { RespWriter::append_error(out, "WRONGTYPE Key is not a valid HyperLogLog string value."); return true; }
            if (changed) notify_key_mutation(args[1], cid);
            RespWriter::append_int(out, changed ? 1 : 0);
            return true;
        }
        if (cmd == "PFCOUNT") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR wrong number of arguments for 'pfcount' command"); return true; }
            std::optional<std::string> cur;
            bool wt = false;
            {
                uint32_t sid = shard_for_key(args[1], cfg_.num_shards);
                std::lock_guard<std::mutex> lk(shards_[sid]->mtx);
                shards_[sid]->shard.get_string(args[1], cur, wt);
            }
            if (wt) { RespWriter::append_error(out, "WRONGTYPE Key is not a valid HyperLogLog string value."); return true; }
            if (!cur) { RespWriter::append_int(out, 0); return true; }
            if (!HyperLogLog::is_valid(*cur)) { RespWriter::append_error(out, "WRONGTYPE Key is not a valid HyperLogLog string value."); return true; }
            RespWriter::append_int(out, static_cast<int64_t>(HyperLogLog::count(*cur)));
            return true;
        }

        // ---- AVX2 AI VECTOR SIMILARITY SEARCH (VADD, VSEARCH, VDEL, VCARD) ----
        if (cmd == "VADD") {
            if (args.size() < 4) { RespWriter::append_error(out, "ERR usage: VADD <index> <id> <f1> [f2 ...]"); return true; }
            std::vector<float> vec;
            vec.reserve(args.size() - 3);
            for (size_t i = 3; i < args.size(); ++i) {
                double d = 0;
                if (!parse_double(args[i], d)) { RespWriter::append_error(out, "ERR invalid float in VADD"); return true; }
                vec.push_back(static_cast<float>(d));
            }
            bool added = false;
            std::string err;
            if (!vectors_.vadd(args[1], args[2], vec, added, err)) {
                RespWriter::append_error(out, err);
                return true;
            }
            RespWriter::append_int(out, added ? 1 : 0);
            return true;
        }
        if (cmd == "VDEL") {
            if (args.size() != 3) { RespWriter::append_error(out, "ERR usage: VDEL <index> <id>"); return true; }
            RespWriter::append_int(out, vectors_.vdel(args[1], args[2]) ? 1 : 0);
            return true;
        }
        if (cmd == "VCARD") {
            if (args.size() != 2) { RespWriter::append_error(out, "ERR usage: VCARD <index>"); return true; }
            RespWriter::append_int(out, static_cast<int64_t>(vectors_.vcard(args[1])));
            return true;
        }
        if (cmd == "VSEARCH") {
            if (args.size() < 4) { RespWriter::append_error(out, "ERR usage: VSEARCH <index> <k> <f1> [f2 ...]"); return true; }
            int64_t k = 0;
            if (!parse_int64(args[2], k) || k < 0 || k > 10000) {
                RespWriter::append_error(out, "ERR invalid top-k in VSEARCH");
                return true;
            }
            std::vector<float> q;
            q.reserve(args.size() - 3);
            for (size_t i = 3; i < args.size(); ++i) {
                double d = 0;
                if (!parse_double(args[i], d)) { RespWriter::append_error(out, "ERR invalid float in VSEARCH"); return true; }
                q.push_back(static_cast<float>(d));
            }
            std::vector<VectorStore::SearchHit> hits;
            std::string err;
            if (!vectors_.vsearch(args[1], q, static_cast<size_t>(k), hits, err)) {
                RespWriter::append_error(out, err);
                return true;
            }
            RespWriter::append_array_hdr(out, hits.size() * 2);
            for (const auto& h : hits) {
                RespWriter::append_bulk(out, h.id);
                RespWriter::append_bulk(out, format_double(static_cast<double>(h.score)));
            }
            return true;
        }

        // ---- 0xNB-LUA SANDBOXED SCRIPTING (EVAL, EVALSHA, EVAL_RO, EVALSHA_RO, SCRIPT) ----
        if (cmd == "SCRIPT") {
            if (args.size() < 2) {
                RespWriter::append_error(out, "ERR wrong number of arguments for 'script' command");
                return true;
            }
            char sb[16];
            std::string_view sub = to_upper_cmd(args[1], sb, sizeof(sb));
            if (sub == "LOAD") {
                if (args.size() != 3) {
                    RespWriter::append_error(out, "ERR wrong number of arguments for 'script|load' command");
                    return true;
                }
                try {
                    auto chunk = lua_cache_.compile_and_cache(args[2]);
                    RespWriter::append_bulk(out, chunk->sha1);
                } catch (const lua::LuaError& ex) {
                    RespWriter::append_error(out, "ERR Error compiling script: " + ex.message);
                }
                return true;
            }
            if (sub == "EXISTS") {
                RespWriter::append_array_hdr(out, args.size() - 2);
                for (size_t i = 2; i < args.size(); ++i) {
                    RespWriter::append_int(out, lua_cache_.exists(args[i]) ? 1 : 0);
                }
                return true;
            }
            if (sub == "FLUSH") {
                if (!(sess.acl_perms & kAclAdmin)) {
                    RespWriter::append_error(out, "NOPERM this user has no permissions to run 'SCRIPT FLUSH'");
                    return true;
                }
                lua_cache_.flush();
                RespWriter::append_ok(out);
                return true;
            }
            RespWriter::append_error(out, "ERR Unknown SCRIPT subcommand");
            return true;
        }

        if (cmd == "EVAL" || cmd == "EVALSHA" || cmd == "EVAL_RO" || cmd == "EVALSHA_RO") {
            if (sess.lua_depth > 0) {
                RespWriter::append_error(out, "ERR recursive EVAL/EVALSHA calls are not allowed");
                return true;
            }
            const bool is_sha = (cmd == "EVALSHA" || cmd == "EVALSHA_RO");
            const bool is_ro  = (cmd == "EVAL_RO" || cmd == "EVALSHA_RO");
            if (!is_ro && cfg_.is_replica) {
                RespWriter::append_error(out, "READONLY You can't run write-capable EVAL against a read only replica. Use EVAL_RO.");
                return true;
            }
            if (args.size() < 3) {
                RespWriter::append_error(out, "ERR wrong number of arguments for 'eval' command");
                return true;
            }
            int64_t numkeys = 0;
            if (!parse_int64(args[2], numkeys) || numkeys < 0) {
                RespWriter::append_error(out, "ERR value is not an integer or out of range");
                return true;
            }
            if (3ULL + static_cast<size_t>(numkeys) > args.size()) {
                RespWriter::append_error(out, "ERR Number of keys can't be greater than number of args");
                return true;
            }

            std::shared_ptr<const lua::LuaChunk> chunk;
            if (is_sha) {
                chunk = lua_cache_.get(args[1]);
                if (!chunk) {
                    RespWriter::append_error(out, "NOSCRIPT No matching script. Please use EVAL.");
                    return true;
                }
            } else {
                try {
                    chunk = lua_cache_.compile_and_cache(args[1]);
                } catch (const lua::LuaError& ex) {
                    RespWriter::append_error(out, "ERR Error compiling script: " + ex.message);
                    return true;
                }
            }

            std::vector<std::string_view> keys;
            keys.reserve(static_cast<size_t>(numkeys));
            for (int64_t i = 0; i < numkeys; ++i) keys.push_back(args[3 + static_cast<size_t>(i)]);
            std::vector<std::string_view> argv;
            for (size_t i = 3 + static_cast<size_t>(numkeys); i < args.size(); ++i) argv.push_back(args[i]);

            bool prev_ro = sess.in_lua_ro;
            sess.in_lua_ro = prev_ro || is_ro;
            ++sess.lua_depth;
            struct LuaGuard {
                ClientSessionState& s; bool pro;
                ~LuaGuard() { --s.lua_depth; s.in_lua_ro = pro; }
            } lg{sess, prev_ro};

            auto cb = [this, &sess](const std::vector<std::string>& cargs) -> std::string {
                std::vector<std::string_view> svs;
                svs.reserve(cargs.size());
                for (const auto& s : cargs) svs.emplace_back(s);
                std::string reply;
                if (!svs.empty()) {
                    char cb_buf[32];
                    std::string_view ccmd = to_upper_cmd(svs[0], cb_buf, sizeof(cb_buf));
                    execute_single(std::span<const std::string_view>(svs.data(), svs.size()), ccmd, sess, reply);
                }
                return reply;
            };

            try {
                lua::VM vm(std::move(cb), sess.resp3);
                lua::Val res = vm.execute(*chunk, keys, argv);
                vm.encode_resp(res, out);
            } catch (const lua::LuaError& ex) {
                RespWriter::append_error(out, "ERR " + ex.message);
            }
            return true;
        }

        RespWriter::append_error(out, "ERR unknown command '" + std::string(args[0]) + "'");
        return true;
    }

    static std::string_view to_upper_cmd(std::string_view in, char* buf, size_t cap) noexcept {
        size_t n = std::min(in.size(), cap);
        for (size_t i = 0; i < n; ++i) {
            unsigned char c = static_cast<unsigned char>(in[i]);
            buf[i] = static_cast<char>(std::toupper(c));
        }
        return std::string_view(buf, n);
    }

    static bool parse_int(std::string_view s, int& out) noexcept {
        auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
        return ec == std::errc{} && p == s.data() + s.size();
    }
    static bool parse_int64(std::string_view s, int64_t& out) noexcept {
        auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
        return ec == std::errc{} && p == s.data() + s.size();
    }
    static bool parse_u64(std::string_view s, uint64_t& out) noexcept {
        auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
        return ec == std::errc{} && p == s.data() + s.size();
    }
    static bool parse_double(std::string_view s, double& out) noexcept {
        std::string tmp(s);
        char* end = nullptr;
        out = std::strtod(tmp.c_str(), &end);
        return end == tmp.c_str() + tmp.size() && std::isfinite(out);
    }
    static std::string format_double(double v) {
        char buf[64];
        auto [p, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        return std::string(buf, static_cast<size_t>(p - buf));
    }

    static bool glob_match(std::string_view pat, std::string_view str) noexcept {
        size_t pi = 0, si = 0, star = std::string_view::npos, match = 0;
        while (si < str.size()) {
            if (pi < pat.size() && (pat[pi] == '?' || pat[pi] == str[si])) {
                ++pi; ++si;
            } else if (pi < pat.size() && pat[pi] == '*') {
                star = pi++; match = si;
            } else if (star != std::string_view::npos) {
                pi = star + 1; si = ++match;
            } else {
                return false;
            }
        }
        while (pi < pat.size() && pat[pi] == '*') ++pi;
        return pi == pat.size();
    }
};

} // namespace oxnb::kv
