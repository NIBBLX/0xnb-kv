#include <sys/stat.h>
#include "oxnb/kv/engine.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace oxnb::kv;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "FAIL at line " << __LINE__ << ": " #cond << "\n";      \
            std::exit(1);                                                        \
        }                                                                        \
    } while (0)

static std::string run_cmd(Engine& eng, const std::vector<std::string>& parts, bool& authed, bool& resp3) {
    std::vector<std::string_view> args;
    args.reserve(parts.size());
    for (const auto& p : parts) args.emplace_back(p);
    std::string out;
    eng.execute_resp(args, authed, resp3, out);
    return out;
}

static void test_slab_allocator() {
    SlabAllocator slab;
    std::vector<uint64_t> handles;
    for (size_t sz : {1, 16, 32, 64, 128, 512, 1024, 4096, 8192, 65536}) {
        uint8_t* p = nullptr;
        uint64_t h = slab.alloc(sz, &p);
        CHECK(p != nullptr);
        std::memset(p, 0xAB, sz);
        handles.push_back(h);
    }
    CHECK(slab.live_bytes() > 0);
    for (uint64_t h : handles) slab.free_block(h);
    CHECK(slab.live_bytes() == 0);

    // Verify O(1) free-list reuse doesn't grow arena_bytes
    size_t arena_before = slab.allocated_bytes();
    for (int i = 0; i < 100; ++i) {
        uint8_t* p = nullptr;
        uint64_t h = slab.alloc(64, &p);
        p[0] = 42;
        slab.free_block(h);
    }
    CHECK(slab.allocated_bytes() == arena_before);
    CHECK(slab.live_bytes() == 0);
    std::cout << "[PASS] test_slab_allocator\n";
}

static void test_swiss_table_scale_and_tombstones() {
    Shard shard;
    constexpr int N = 20000;
    for (int i = 0; i < N; ++i) {
        std::string k = "key:" + std::to_string(i);
        std::string v = "val:" + std::to_string(i * 3);
        CHECK(shard.set_string(k, v).ok);
    }
    CHECK(shard.key_count() == N);

    for (int i = 0; i < N; i += 2) {
        CHECK(shard.del_key("key:" + std::to_string(i)));
    }
    CHECK(shard.key_count() == N / 2);

    // Re-insert into tombstones
    for (int i = 0; i < N; i += 2) {
        CHECK(shard.set_string("key:" + std::to_string(i), "new:" + std::to_string(i)).ok);
    }
    CHECK(shard.key_count() == N);

    for (int i = 0; i < N; ++i) {
        auto sv = shard.get_sv("key:" + std::to_string(i));
        CHECK(sv.has_value());
        std::string expected = (i % 2 == 0) ? ("new:" + std::to_string(i)) : ("val:" + std::to_string(i * 3));
        CHECK(*sv == expected);
    }
    std::cout << "[PASS] test_swiss_table_scale_and_tombstones\n";
}

static void test_strings_and_binary_safety() {
    EngineConfig cfg;
    cfg.num_shards = 4;
    Engine eng(cfg);
    bool authed = true, resp3 = false;

    std::string bin_k("k\0with\r\nbytes", 13);
    std::string bin_v("\x00\x01\xFF\r\n\x00hello", 11);
    CHECK(eng.set(bin_k, bin_v));
    auto got = eng.get(bin_k);
    CHECK(got.has_value() && *got == bin_v);

    // SET NX / XX / GET / KEEPTTL
    CHECK(run_cmd(eng, {"SET", "s1", "v1", "NX"}, authed, resp3) == "+OK\r\n");
    CHECK(run_cmd(eng, {"SET", "s1", "v2", "NX"}, authed, resp3) == "$-1\r\n");
    CHECK(run_cmd(eng, {"SET", "s1", "v2", "XX", "GET"}, authed, resp3) == "$2\r\nv1\r\n");
    CHECK(run_cmd(eng, {"SET", "missing", "v", "XX"}, authed, resp3) == "$-1\r\n");

    CHECK(run_cmd(eng, {"INCR", "cnt"}, authed, resp3) == ":1\r\n");
    CHECK(run_cmd(eng, {"INCRBY", "cnt", "9"}, authed, resp3) == ":10\r\n");
    CHECK(run_cmd(eng, {"DECRBY", "cnt", "3"}, authed, resp3) == ":7\r\n");
    CHECK(run_cmd(eng, {"APPEND", "cnt", "00"}, authed, resp3) == ":3\r\n");
    CHECK(run_cmd(eng, {"GETDEL", "cnt"}, authed, resp3) == "$3\r\n700\r\n");
    CHECK(run_cmd(eng, {"GET", "cnt"}, authed, resp3) == "$-1\r\n");
    std::cout << "[PASS] test_strings_and_binary_safety\n";
}

static void test_ttl_and_eviction() {
    Shard s;
    SetOptions opts;
    opts.ttl_ms = 80;
    CHECK(s.set_string("ephem", "123", opts).ok);
    CHECK(s.pttl_key("ephem") > 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(130));
    CHECK(!s.get_sv("ephem").has_value());
    CHECK(s.pttl_key("ephem") == -2);

    // LRU Eviction under maxmemory
    Shard bounded;
    bounded.configure(8192, EvictionPolicy::AllKeysLRU);
    for (int i = 0; i < 400; ++i) {
        std::string k = "evict:" + std::to_string(i);
        std::string v(64, 'x');
        bounded.set_string(k, v);
    }
    CHECK(bounded.memory_bytes() <= 8192);
    CHECK(bounded.stats().evicted_keys > 0);
    std::cout << "[PASS] test_ttl_and_eviction\n";
}

static void test_collections_and_wrongtype() {
    EngineConfig c2; c2.num_shards = 2; Engine eng(c2);
    bool a = true, r3 = false;

    // Hash
    CHECK(run_cmd(eng, {"HSET", "h1", "f1", "v1", "f2", "v2"}, a, r3) == ":2\r\n");
    CHECK(run_cmd(eng, {"HGET", "h1", "f1"}, a, r3) == "$2\r\nv1\r\n");
    CHECK(run_cmd(eng, {"HLEN", "h1"}, a, r3) == ":2\r\n");
    CHECK(run_cmd(eng, {"GET", "h1"}, a, r3).rfind("-WRONGTYPE", 0) == 0);

    // List
    CHECK(run_cmd(eng, {"RPUSH", "l1", "a", "b", "c"}, a, r3) == ":3\r\n");
    CHECK(run_cmd(eng, {"LPOP", "l1"}, a, r3) == "$1\r\na\r\n");
    CHECK(run_cmd(eng, {"LRANGE", "l1", "0", "-1"}, a, r3) == "*2\r\n$1\r\nb\r\n$1\r\nc\r\n");

    // Set
    CHECK(run_cmd(eng, {"SADD", "set1", "x", "y", "x"}, a, r3) == ":2\r\n");
    CHECK(run_cmd(eng, {"SISMEMBER", "set1", "y"}, a, r3) == ":1\r\n");
    CHECK(run_cmd(eng, {"SCARD", "set1"}, a, r3) == ":2\r\n");

    // ZSet
    CHECK(run_cmd(eng, {"ZADD", "z1", "10.5", "alice", "5.0", "bob", "20", "charlie"}, a, r3) == ":3\r\n");
    CHECK(run_cmd(eng, {"ZRANGE", "z1", "0", "-1"}, a, r3) == "*3\r\n$3\r\nbob\r\n$5\r\nalice\r\n$7\r\ncharlie\r\n");
    CHECK(run_cmd(eng, {"ZREVRANGE", "z1", "0", "0", "WITHSCORES"}, a, r3) == "*2\r\n$7\r\ncharlie\r\n$2\r\n20\r\n");
    std::cout << "[PASS] test_collections_and_wrongtype\n";
}

static void test_hash_tags_and_scan() {
    for (int i = 0; i < 100; ++i) {
        uint32_t s1 = shard_for_key("user:{tenant42}:profile:" + std::to_string(i), 16);
        uint32_t s2 = shard_for_key("user:{tenant42}:cart:" + std::to_string(i), 16);
        CHECK(s1 == s2);
    }

    Shard shard;
    std::set<std::string> expected;
    for (int i = 0; i < 250; ++i) {
        std::string k = "sc:" + std::to_string(i);
        shard.set_string(k, "v");
        expected.insert(k);
    }
    std::set<std::string> seen;
    size_t cur = 0;
    do {
        auto [next_cur, keys] = shard.scan(cur, 17);
        for (const auto& k : keys) seen.insert(k);
        cur = next_cur;
    } while (cur != 0);
    CHECK(seen == expected);
    std::cout << "[PASS] test_hash_tags_and_scan\n";
}

static void test_snapshot_and_wal_crash_recovery() {
    const std::string dir = "/tmp/oxnb_kv_test_persist";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);

    {
        Shard s;
        CHECK(s.enable_wal(dir + "/shard_0.wal"));
        s.set_string("alpha", "one");
        s.set_string("beta", "two");
        s.del_key("alpha");
        bool cr = false, wt = false;
        s.hset("myhash", "f", "v", cr, wt);
        CHECK(s.save_snapshot(dir + "/shard_0.oxkv"));
        s.set_string("gamma", "wal_only_after_snap");
        s.close_wal();
    }

    // Simulate torn WAL tail (corrupt bytes appended at EOF)
    {
        FILE* fp = std::fopen((dir + "/shard_0.wal").c_str(), "ab");
        CHECK(fp != nullptr);
        const char garbage[] = "TORN_TAIL_BYTES_12345";
        CHECK(std::fwrite(garbage, 1, sizeof(garbage), fp) == sizeof(garbage));
        std::fclose(fp);
    }

    // Reload snapshot + WAL
    {
        Shard s2;
        CHECK(s2.load_snapshot(dir + "/shard_0.oxkv"));
        CHECK(s2.enable_wal(dir + "/shard_0.wal"));
        CHECK(!s2.get_sv("alpha").has_value());
        CHECK(s2.get_sv("beta").value() == "two");
        CHECK(s2.get_sv("gamma").value() == "wal_only_after_snap");
        std::optional<std::string> hv;
        bool wt = false;
        CHECK(s2.hget("myhash", "f", hv, wt) && hv.value() == "v");
    }

    // Corrupt snapshot CRC check -> must reject cleanly without wiping existing shard
    {
        FILE* fp = std::fopen((dir + "/shard_0.oxkv").c_str(), "r+b");
        CHECK(fp != nullptr);
        std::fseek(fp, 15, SEEK_SET);
        uint8_t b = 0;
        CHECK(std::fread(&b, 1, 1, fp) == 1);
        b ^= 0xFF;
        std::fseek(fp, 15, SEEK_SET);
        CHECK(std::fwrite(&b, 1, 1, fp) == 1);
        std::fclose(fp);

        Shard s3;
        s3.set_string("keep_me", "intact");
        CHECK(!s3.load_snapshot(dir + "/shard_0.oxkv"));
        CHECK(s3.get_sv("keep_me").value() == "intact");
    }

    std::filesystem::remove_all(dir);
    std::cout << "[PASS] test_snapshot_and_wal_crash_recovery\n";
}

static void test_resp_parser_and_auth() {
    std::string wire = "*3\r\n$3\r\nSET\r\n$1\r\na\r\n$1\r\nb\r\nPING\r\n*2\r\n$3\r\nGET\r\n$1\r\na";
    std::vector<std::string_view> args;
    size_t consumed = 0;

    CHECK(RespParser::parse_one(wire.data(), wire.size(), args, consumed) == RespParseStatus::Ok);
    CHECK(args.size() == 3 && args[0] == "SET" && args[2] == "b");

    size_t off = consumed;
    CHECK(RespParser::parse_one(wire.data() + off, wire.size() - off, args, consumed) == RespParseStatus::Ok);
    CHECK(args.size() == 1 && args[0] == "PING");

    off += consumed;
    CHECK(RespParser::parse_one(wire.data() + off, wire.size() - off, args, consumed) == RespParseStatus::Incomplete);

    // DoS huge bulk length rejection
    std::string dos = "*1\r\n$9999999999\r\n";
    CHECK(RespParser::parse_one(dos.data(), dos.size(), args, consumed) == RespParseStatus::Error);

    // Auth test
    EngineConfig ca; ca.num_shards = 2; ca.requirepass = "s3cr3t"; Engine eng(ca);
    bool authed = false, r3 = false;
    CHECK(run_cmd(eng, {"GET", "x"}, authed, r3).rfind("-NOAUTH", 0) == 0);
    CHECK(run_cmd(eng, {"AUTH", "wrong"}, authed, r3).rfind("-WRONGPASS", 0) == 0);
    CHECK(run_cmd(eng, {"AUTH", "s3cr3t"}, authed, r3) == "+OK\r\n");
    CHECK(authed);
    CHECK(run_cmd(eng, {"PING"}, authed, r3) == "+PONG\r\n");
    std::cout << "[PASS] test_resp_parser_and_auth\n";
}

static void test_multithread_stress() {
    EngineConfig c4; c4.num_shards = 4; Engine eng(c4);
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&eng, t]() {
            bool a = true, r3 = false;
            for (int i = 0; i < 2500; ++i) {
                std::string k = "mt:" + std::to_string((t * 1000) + (i % 500));
                eng.set(k, "val:" + std::to_string(i));
                auto g = eng.get(k);
                (void)g;
                if (i % 5 == 0) eng.del(k);
                if (i % 7 == 0) run_cmd(eng, {"INCR", "mt_ctr:" + std::to_string(i % 16)}, a, r3);
            }
        });
    }
    for (auto& th : threads) th.join();
    CHECK(eng.dbsize() > 0);
    std::cout << "[PASS] test_multithread_stress\n";
}


static void test_advanced_features() {
    // 1. 0-Byte LFU Eviction
    Shard lfu_shard;
    lfu_shard.configure(8192, EvictionPolicy::AllKeysLFU);
    lfu_shard.set_string("hot_key", std::string(64, 'H'));
    for (int i = 0; i < 30; ++i) lfu_shard.get_sv("hot_key"); // boost frequency
    for (int i = 0; i < 400; ++i) {
        lfu_shard.set_string("cold:" + std::to_string(i), std::string(64, 'C'));
    }
    CHECK(lfu_shard.memory_bytes() <= 8192);
    CHECK(lfu_shard.stats().evicted_keys > 0);

    // 2. Redis 8.0 Per-Field Hash TTL + HINCRBY / HEXISTS / HKEYS / HVALS
    EngineConfig cfg;
    cfg.num_shards = 2;
    Engine eng(cfg);
    ClientSessionState sess;
    auto exec = [&](const std::vector<std::string>& parts) {
        std::vector<std::string_view> svs;
        for (const auto& p : parts) svs.emplace_back(p);
        std::string out;
        eng.execute_resp(svs, sess, out);
        return out;
    };
    CHECK(exec({"HSET", "uhash", "f1", "10", "f2", "20"}) == ":2\r\n");
    CHECK(exec({"HINCRBY", "uhash", "f1", "5"}) == ":15\r\n");
    CHECK(exec({"HEXISTS", "uhash", "f1"}) == ":1\r\n");
    CHECK(exec({"HPEXPIRE", "uhash", "80", "FIELDS", "1", "f2"}) == "*1\r\n:1\r\n");
    CHECK(exec({"HPERSIST", "uhash", "FIELDS", "1", "f1"}) == "*1\r\n:-1\r\n");
    std::this_thread::sleep_for(std::chrono::milliseconds(130));
    CHECK(exec({"HGET", "uhash", "f2"}) == "$-1\r\n");
    CHECK(exec({"HGET", "uhash", "f1"}) == "$2\r\n15\r\n");

    // 3. MULTI / EXEC / DISCARD
    CHECK(exec({"MULTI"}) == "+OK\r\n");
    CHECK(exec({"SET", "tx_k", "1"}) == "+QUEUED\r\n");
    CHECK(exec({"INCR", "tx_k"}) == "+QUEUED\r\n");
    CHECK(exec({"EXEC"}) == "*2\r\n+OK\r\n:2\r\n");
    CHECK(exec({"MULTI"}) == "+OK\r\n");
    CHECK(exec({"SET", "tx_k", "999"}) == "+QUEUED\r\n");
    CHECK(exec({"DISCARD"}) == "+OK\r\n");
    CHECK(exec({"GET", "tx_k"}) == "$1\r\n2\r\n");

    // 4. LINDEX, ZINCRBY, ZRANK
    CHECK(exec({"RPUSH", "mylist", "x", "y", "z"}) == ":3\r\n");
    CHECK(exec({"LINDEX", "mylist", "-1"}) == "$1\r\nz\r\n");
    CHECK(exec({"ZADD", "lb", "10", "p1", "20", "p2"}) == ":2\r\n");
    CHECK(exec({"ZINCRBY", "lb", "15", "p1"}) == "$2\r\n25\r\n");
    CHECK(exec({"ZRANK", "lb", "p1"}) == ":1\r\n");
    CHECK(exec({"ZREVRANK", "lb", "p1"}) == ":0\r\n");
    std::cout << "[PASS] test_advanced_features\n";
}


void test_security_and_durability_regressions() {
    // 1. HIGH-01: RESP parser pre-allocation OOM defense & inline >64KB cap
    {
        std::vector<std::string_view> args;
        size_t consumed = 0;
        const char* bomb = "*1048576\r\n";
        auto st = RespParser::parse_one(bomb, std::strlen(bomb), args, consumed);
        CHECK(st == RespParseStatus::Incomplete);
        CHECK(args.capacity() <= 16);

        std::string huge_inline(70000, 'A');
        huge_inline.push_back('\n');
        st = RespParser::parse_one(huge_inline.data(), huge_inline.size(), args, consumed);
        CHECK(st == RespParseStatus::Error);
    }

    // 2. CRIT-01: Double-restart torn WAL recovery (corrupt tail must be truncated)
    std::string dir = "/tmp/oxnb_kv_reg_" + std::to_string(::getpid());
    ::mkdir(dir.c_str(), 0755);
    std::string wal_file = dir + "/shard_0.wal";
    ::unlink(wal_file.c_str());

    {
        EngineConfig cfg;
        cfg.num_shards = 1;
        cfg.data_dir = dir;
        cfg.enable_wal = true;
        cfg.wal_fsync = true;
        Engine eng(cfg);
        CHECK(eng.set("before_crash", "v1"));
    }
    // Append garbage torn tail to WAL
    {
        int fd = ::open(wal_file.c_str(), O_WRONLY | O_APPEND);
        CHECK(fd >= 0);
        const char junk[] = "\x31\x57\x56\x4b\x01\x00\x00\x00\x00\xff\xff\x00\x00";
        ssize_t w = ::write(fd, junk, sizeof(junk) - 1);
        CHECK(w == static_cast<ssize_t>(sizeof(junk) - 1));
        ::close(fd);
    }
    // Restart 1: recovers "before_crash", truncates torn tail, writes "after_restart1"
    {
        EngineConfig cfg;
        cfg.num_shards = 1;
        cfg.data_dir = dir;
        cfg.enable_wal = true;
        cfg.wal_fsync = true;
        Engine eng(cfg);
        CHECK(eng.get("before_crash") == std::optional<std::string>("v1"));
        CHECK(eng.set("after_restart1", "v2"));
    }
    // Restart 2: MUST recover BOTH "before_crash" AND "after_restart1"
    {
        EngineConfig cfg;
        cfg.num_shards = 1;
        cfg.data_dir = dir;
        cfg.enable_wal = true;
        Engine eng(cfg);
        CHECK(eng.get("before_crash") == std::optional<std::string>("v1"));
        CHECK(eng.get("after_restart1") == std::optional<std::string>("v2"));
    }

    // 3. CRIT-02 & NEW-04: All-type WAL replay + FLUSHALL WAL truncation
    {
        EngineConfig cfg;
        cfg.num_shards = 1;
        cfg.data_dir = dir;
        cfg.enable_wal = true;
        Engine eng(cfg);
        ClientSessionState sess;
        auto exec = [&](const std::vector<std::string>& parts) {
            std::vector<std::string_view> svs;
            for (const auto& p : parts) svs.emplace_back(p);
            std::string out;
            eng.execute_resp(svs, sess, out);
            return out;
        };
        CHECK(exec({"FLUSHALL"}) == "+OK\r\n");
        CHECK(exec({"HSET", "h1", "f1", "val1", "f2", "val2"}) == ":2\r\n");
        CHECK(exec({"HDEL", "h1", "f2"}) == ":1\r\n");
        CHECK(exec({"RPUSH", "l1", "a", "b", "c"}) == ":3\r\n");
        CHECK(exec({"LPOP", "l1"}) == "$1\r\na\r\n");
        CHECK(exec({"SADD", "s1", "m1", "m2"}) == ":2\r\n");
        CHECK(exec({"SREM", "s1", "m1"}) == ":1\r\n");
        CHECK(exec({"ZADD", "z1", "10.5", "p1", "20.5", "p2"}) == ":2\r\n");
        CHECK(exec({"ZREM", "z1", "p1"}) == ":1\r\n");
        CHECK(exec({"SET", "k_exp", "alive", "EX", "3600"}) == "+OK\r\n");
        CHECK(exec({"PERSIST", "k_exp"}) == ":1\r\n");
    }
    // Restart 3: flushed keys must NOT resurrect; all struct mutations MUST survive
    {
        EngineConfig cfg;
        cfg.num_shards = 1;
        cfg.data_dir = dir;
        cfg.enable_wal = true;
        Engine eng(cfg);
        ClientSessionState sess;
        auto exec = [&](const std::vector<std::string>& parts) {
            std::vector<std::string_view> svs;
            for (const auto& p : parts) svs.emplace_back(p);
            std::string out;
            eng.execute_resp(svs, sess, out);
            return out;
        };
        CHECK(!eng.get("before_crash").has_value());
        CHECK(!eng.get("after_restart1").has_value());
        CHECK(exec({"HGET", "h1", "f1"}) == "$4\r\nval1\r\n");
        CHECK(exec({"HGET", "h1", "f2"}) == "$-1\r\n");
        CHECK(exec({"LRANGE", "l1", "0", "-1"}) == "*2\r\n$1\r\nb\r\n$1\r\nc\r\n");
        CHECK(exec({"SISMEMBER", "s1", "m1"}) == ":0\r\n");
        CHECK(exec({"SISMEMBER", "s1", "m2"}) == ":1\r\n");
        CHECK(exec({"ZSCORE", "z1", "p1"}) == "$-1\r\n");
        CHECK(exec({"ZSCORE", "z1", "p2"}) == "$4\r\n20.5\r\n");
        CHECK(exec({"TTL", "k_exp"}) == ":-1\r\n");

        // 4. NEW-01 & NEW-02: Snapshot v2 Hash-Field TTL persistence + HDEL TTL cleanup
        CHECK(exec({"HSET", "h_ttl", "keep", "1", "ephemeral", "2", "delme", "3"}) == ":3\r\n");
        CHECK(exec({"HPEXPIRE", "h_ttl", "250", "FIELDS", "2", "ephemeral", "delme"}) == "*2\r\n:1\r\n:1\r\n");
        CHECK(exec({"HDEL", "h_ttl", "delme"}) == ":1\r\n");
        CHECK(eng.save_all());
    }
    {
        EngineConfig cfg;
        cfg.num_shards = 1;
        cfg.data_dir = dir;
        cfg.enable_wal = false;
        Engine eng(cfg);
        ClientSessionState sess;
        auto exec = [&](const std::vector<std::string>& parts) {
            std::vector<std::string_view> svs;
            for (const auto& p : parts) svs.emplace_back(p);
            std::string out;
            eng.execute_resp(svs, sess, out);
            return out;
        };
        CHECK(exec({"HGET", "h_ttl", "keep"}) == "$1\r\n1\r\n");
        CHECK(exec({"HGET", "h_ttl", "ephemeral"}) == "$1\r\n2\r\n");
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        CHECK(exec({"HGET", "h_ttl", "ephemeral"}) == "$-1\r\n");
        CHECK(exec({"HGET", "h_ttl", "keep"}) == "$1\r\n1\r\n");
    }

    // 5. MED-01 & MED-02: AUTH username validation + MULTI queue cap (10000)
    {
        EngineConfig cfg;
        cfg.num_shards = 1;
        cfg.requirepass = "s3cr3t";
        Engine eng(cfg);
        ClientSessionState sess;
        sess.authed = false;
        auto exec = [&](const std::vector<std::string>& parts) {
            std::vector<std::string_view> svs;
            for (const auto& p : parts) svs.emplace_back(p);
            std::string out;
            eng.execute_resp(svs, sess, out);
            return out;
        };
        CHECK(exec({"AUTH", "hacker", "s3cr3t"}).rfind("-WRONGPASS", 0) == 0);
        CHECK(exec({"HELLO", "3", "AUTH", "hacker", "s3cr3t"}).rfind("-WRONGPASS", 0) == 0);
        CHECK(exec({"AUTH", "default", "s3cr3t"}) == "+OK\r\n");

        CHECK(exec({"MULTI"}) == "+OK\r\n");
        for (int i = 0; i < 10000; ++i) {
            CHECK(exec({"PING"}) == "+QUEUED\r\n");
        }
        CHECK(exec({"PING"}).rfind("-ERR MULTI queue limit exceeded", 0) == 0);
        CHECK(exec({"DISCARD"}) == "+OK\r\n");
    }

    ::unlink((dir + "/shard_0.snap").c_str());
    ::unlink(wal_file.c_str());
    ::rmdir(dir.c_str());
    // 6. BUG-13: Eviction under sparse hash table (20 MB flood into 2 MB shard cap)
    {
        Shard ev_shard;
        ev_shard.configure(2ULL * 1024ULL * 1024ULL, EvictionPolicy::AllKeysLRU);
        std::string val4k(4096, 'X');
        for (int i = 0; i < 2000; ++i) {
            auto r = ev_shard.set_string("ev:" + std::to_string(i), val4k);
            CHECK(r.ok);
        }
        CHECK(ev_shard.memory_bytes() <= 2ULL * 1024ULL * 1024ULL);
        CHECK(ev_shard.stats().evicted_keys > 0);
    }

    std::cout << "[PASS] test_security_and_durability_regressions\n";
}


void test_v2_enterprise_features() {
    std::string dir = "/tmp/oxnb_v2_" + std::to_string(::getpid());
    ::mkdir(dir.c_str(), 0755);
    ::unlink((dir + "/shard_0.wal").c_str());
    ::unlink((dir + "/shard_0.snap").c_str());

    // 1. Streams (XADD, XLEN, XRANGE, XREVRANGE, XREAD, XDEL) + WAL/Snapshot persistence
    {
        EngineConfig cfg;
        cfg.num_shards = 1;
        cfg.single_threaded = true; // Zero-mutex 1-core fast path!
        cfg.data_dir = dir;
        cfg.enable_wal = true;
        cfg.wal_fsync = true;
        cfg.wal_group_commit = true;
        Engine eng(cfg);
        ClientSessionState sess;
        auto exec = [&](const std::vector<std::string>& parts) {
            std::vector<std::string_view> svs;
            for (const auto& p : parts) svs.emplace_back(p);
            std::string out;
            eng.execute_resp(svs, sess, out);
            return out;
        };

        CHECK(exec({"XADD", "events", "1000-0", "type", "order", "amt", "499"}) == "$6\r\n1000-0\r\n");
        CHECK(exec({"XADD", "events", "1000-1", "type", "paid", "amt", "499"}) == "$6\r\n1000-1\r\n");
        CHECK(exec({"XADD", "events", "999-0", "bad", "id"}).rfind("-ERR", 0) == 0);
        CHECK(exec({"XLEN", "events"}) == ":2\r\n");
        CHECK(exec({"XRANGE", "events", "-", "+"}).find("1000-0") != std::string::npos);
        CHECK(exec({"XREAD", "COUNT", "1", "STREAMS", "events", "1000-0"}).find("1000-1") != std::string::npos);
        CHECK(exec({"XDEL", "events", "1000-0"}) == ":1\r\n");
        CHECK(exec({"XLEN", "events"}) == ":1\r\n");

        // 2. Geospatial (GEOADD, GEOPOS, GEODIST, GEOSEARCH)
        CHECK(exec({"GEOADD", "cities", "85.3096", "23.3441", "Ranchi", "88.3639", "22.5726", "Kolkata"}) == ":2\r\n");
        CHECK(exec({"GEOPOS", "cities", "Ranchi"}).find("85.309") != std::string::npos);
        std::string dist_out = exec({"GEODIST", "cities", "Ranchi", "Kolkata", "km"});
        CHECK(dist_out.find("32") != std::string::npos || dist_out.find("33") != std::string::npos);
        std::string srch = exec({"GEOSEARCH", "cities", "FROMLONLAT", "85.3096", "23.3441", "BYRADIUS", "50", "km", "WITHDIST"});
        CHECK(srch.find("Ranchi") != std::string::npos);
        CHECK(srch.find("Kolkata") == std::string::npos);

        // 3. Multi-User ACLs (ACL SETUSER, AUTH, NOPERM, ACL WHOAMI, ACL DELUSER)
        CHECK(exec({"ACL", "SETUSER", "readonly_u", "on", ">ro_pass", "+@read", "-@write"}) == "+OK\r\n");
        ClientSessionState ro_sess;
        ro_sess.authed = false;
        auto exec_ro = [&](const std::vector<std::string>& parts) {
            std::vector<std::string_view> svs;
            for (const auto& p : parts) svs.emplace_back(p);
            std::string out;
            eng.execute_resp(svs, ro_sess, out);
            return out;
        };
        CHECK(exec_ro({"AUTH", "readonly_u", "wrong"}).rfind("-WRONGPASS", 0) == 0);
        CHECK(exec_ro({"AUTH", "readonly_u", "ro_pass"}) == "+OK\r\n");
        CHECK(exec_ro({"ACL", "WHOAMI"}) == "$10\r\nreadonly_u\r\n");
        CHECK(exec_ro({"XLEN", "events"}) == ":1\r\n");
        CHECK(exec_ro({"SET", "blocked", "1"}).rfind("-NOPERM", 0) == 0);
        CHECK(exec({"ACL", "DELUSER", "readonly_u"}) == ":1\r\n");

        eng.flush_wal_batch();
        CHECK(eng.save_all());
    }

    // Verify Stream + Geo survived Snapshot v2 reload
    {
        EngineConfig cfg;
        cfg.num_shards = 1;
        cfg.data_dir = dir;
        cfg.enable_wal = true;
        Engine eng(cfg);
        ClientSessionState sess;
        auto exec = [&](const std::vector<std::string>& parts) {
            std::vector<std::string_view> svs;
            for (const auto& p : parts) svs.emplace_back(p);
            std::string out;
            eng.execute_resp(svs, sess, out);
            return out;
        };
        CHECK(exec({"XLEN", "events"}) == ":1\r\n");
        CHECK(exec({"XRANGE", "events", "-", "+"}).find("1000-1") != std::string::npos);
        CHECK(exec({"GEOPOS", "cities", "Ranchi"}).find("85.309") != std::string::npos);
    }

    ::unlink((dir + "/shard_0.wal").c_str());
    ::unlink((dir + "/shard_0.snap").c_str());
    ::rmdir(dir.c_str());
    std::cout << "[PASS] test_v2_enterprise_features\n";
}


static void test_v3_server_top_features() {
    // 1. Zero-allocation flat arena RespParser::parse_one_append
    {
        std::string wire =
            "*3\r\n$3\r\nSET\r\n$2\r\nk1\r\n$2\r\nv1\r\n"
            "*2\r\n$3\r\nGET\r\n$2\r\nk1\r\n";
        std::vector<std::string_view> flat;
        size_t off = 0, cnt = 0, consumed = 0;
        CHECK(RespParser::parse_one_append(wire.data() + off, wire.size() - off, flat, cnt, consumed) == RespParseStatus::Ok);
        CHECK(cnt == 3 && flat.size() == 3 && flat[0] == "SET" && flat[1] == "k1" && flat[2] == "v1");
        off += consumed;
        CHECK(RespParser::parse_one_append(wire.data() + off, wire.size() - off, flat, cnt, consumed) == RespParseStatus::Ok);
        CHECK(cnt == 2 && flat.size() == 5 && flat[3] == "GET" && flat[4] == "k1");

        // OOM bomb rejected cleanly without mutating flat_args
        std::string bomb = "*1048576\r\n$1\r\na\r\n";
        size_t before = flat.size();
        CHECK(RespParser::parse_one_append(bomb.data(), bomb.size(), flat, cnt, consumed) == RespParseStatus::Incomplete);
        CHECK(flat.size() == before);
    }

    // 2. Zero-copy Shard::get_string_into_resp (RESP2 + RESP3 + WRONGTYPE)
    {
        Shard sh;
        sh.set_string("zk", "hello-zero-copy");
        std::string out;
        bool wt = false;
        CHECK(sh.get_string_into_resp("zk", false, out, wt));
        CHECK(!wt && out == "$15\r\nhello-zero-copy\r\n");
        out.clear();
        CHECK(sh.get_string_into_resp("missing", false, out, wt));
        CHECK(!wt && out == "$-1\r\n");
        out.clear();
        CHECK(sh.get_string_into_resp("missing", true, out, wt));
        CHECK(!wt && out == "_\r\n");
        bool added = false; sh.sadd("zlist", "a", added, wt);
        out.clear();
        CHECK(!sh.get_string_into_resp("zlist", false, out, wt));
        CHECK(wt);
    }

    // 3. PSYNC circular replication backlog (+FULLRESYNC + partial +CONTINUE delta + fallback)
    {
        EngineConfig cfg;
        cfg.num_shards = 8; // Striped multi-shard
        cfg.repl_backlog_bytes = 4096;
        Engine eng(cfg);

        auto mb = eng.register_client(-1);
        ClientSessionState sess;
        sess.authed = true;
        sess.mailbox = mb;

        auto exec = [&](std::initializer_list<std::string_view> parts) {
            std::vector<std::string_view> svs(parts);
            std::string out;
            eng.execute_resp(svs, sess, out);
            return out;
        };

        // HELLO 3 reports v3.0.0
        CHECK(exec({"HELLO", "3"}).find("4.1.0") != std::string::npos);

        // Initial REPLSYNC activates backlog & returns +FULLRESYNC <repl_id> <offset>
        CHECK(exec({"SET", "base", "v0"}) == "+OK\r\n");
        std::string full = exec({"REPLSYNC"});
        CHECK(full.starts_with("+FULLRESYNC " + eng.repl_id() + " "));
        CHECK(full.find("base") != std::string::npos);
        uint64_t off_after_full = eng.repl_offset();

        // Simulate replica disconnect, then write 2 mutations while disconnected
        eng.unregister_client(mb);
        auto writer_mb = eng.register_client(-1);
        ClientSessionState wsess;
        wsess.authed = true;
        wsess.mailbox = writer_mb;
        {
            std::string o;
            eng.execute_resp(std::vector<std::string_view>{"SET", "delta1", "val1"}, wsess, o);
            CHECK(o == "+OK\r\n");
            o.clear();
            eng.execute_resp(std::vector<std::string_view>{"SET", "delta2", "val2"}, wsess, o);
            CHECK(o == "+OK\r\n");
        }
        CHECK(eng.repl_offset() > off_after_full);

        // Replica reconnects and sends PSYNC <repl_id> <off_after_full> -> MUST get +CONTINUE + ONLY delta!
        auto mb2 = eng.register_client(-1);
        ClientSessionState sess2;
        sess2.authed = true;
        sess2.mailbox = mb2;
        std::string off_str = std::to_string(off_after_full);
        std::string cont;
        eng.execute_resp(std::vector<std::string_view>{"PSYNC", eng.repl_id(), off_str}, sess2, cont);
        CHECK(cont.starts_with("+CONTINUE " + eng.repl_id() + " "));
        CHECK(cont.find("delta1") != std::string::npos);
        CHECK(cont.find("delta2") != std::string::npos);
        CHECK(cont.find("base") == std::string::npos); // Only missed delta, NOT full dump!

        // Wrong repl_id -> MUST fall back to +FULLRESYNC
        std::string fallback;
        eng.execute_resp(std::vector<std::string_view>{"PSYNC", "0000000000000000000000000000000000000000", "0"}, sess2, fallback);
        CHECK(fallback.starts_with("+FULLRESYNC " + eng.repl_id() + " "));
        CHECK(fallback.find("base") != std::string::npos);

        // active_expire_tick_worker covers striped shards cleanly
        eng.active_expire_tick_worker(0, 2, 10);
        eng.active_expire_tick_worker(1, 2, 10);

        eng.unregister_client(mb2);
        eng.unregister_client(writer_mb);
    }

    std::cout << "[PASS] test_v3_server_top_features\n";
}


static void test_v4_lua_engine_and_security() {
    // 1. FIPS 180-4 SHA-1 Known-Answer Test
    CHECK(sha1_hex("abc") == "a9993e364706816aba3e25717850c26c9cd0d89d");
    CHECK(sha1_hex("") == "da39a3ee5e6b4b0d3255bfef95601890afd80709");

    EngineConfig cfg;
    cfg.num_shards = 8;
    Engine eng(cfg);
    ClientSessionState sess;
    sess.authed = true;
    sess.acl_perms = kAclAll;

    auto exec = [&](std::initializer_list<std::string_view> parts) {
        std::vector<std::string_view> svs(parts);
        std::string out;
        eng.execute_resp(svs, sess, out);
        return out;
    };

    // 2. Atomic Wallet Deduction via SCRIPT LOAD + EVALSHA
    CHECK(exec({"SET", "wallet:akash", "500"}) == "+OK\r\n");
    const std::string wallet_script =
        "local bal = tonumber(redis.call('GET', KEYS[1]) or '0')\n"
        "local cost = tonumber(ARGV[1])\n"
        "if bal >= cost then\n"
        "  redis.call('DECRBY', KEYS[1], cost)\n"
        "  return bal - cost\n"
        "else\n"
        "  return redis.error_reply('INSUFFICIENT_FUNDS')\n"
        "end";
    std::string load_r = exec({"SCRIPT", "LOAD", wallet_script});
    std::string expected_sha = sha1_hex(wallet_script);
    CHECK(load_r == ("$40\r\n" + expected_sha + "\r\n"));
    CHECK(exec({"SCRIPT", "EXISTS", expected_sha, "deadbeef"}) == "*2\r\n:1\r\n:0\r\n");

    CHECK(exec({"EVALSHA", expected_sha, "1", "wallet:akash", "150"}) == ":350\r\n");
    CHECK(exec({"GET", "wallet:akash"}) == "$3\r\n350\r\n");
    CHECK(exec({"EVALSHA", expected_sha, "1", "wallet:akash", "400"}) == "-INSUFFICIENT_FUNDS\r\n");
    CHECK(exec({"GET", "wallet:akash"}) == "$3\r\n350\r\n");

    // 3. Full Lua features: loops, functions, tables, bit.*, string.*, cjson.*
    CHECK(exec({"EVAL",
        "local function fact(n) if n <= 1 then return 1 end return n * fact(n - 1) end "
        "local sum = 0 for i = 1, 5 do sum = sum + i end "
        "return {fact(5), sum, bit.band(0xFF, 0x0F), string.upper('ok')}",
        "0"}) == "*4\r\n:120\r\n:15\r\n:15\r\n$2\r\nOK\r\n");

    CHECK(exec({"EVAL",
        "local obj = cjson.decode('{\"a\":42,\"b\":\"hi\"}') "
        "return {obj.a, obj.b, cjson.encode({10, 20})}",
        "0"}) == "*3\r\n:42\r\n$2\r\nhi\r\n$7\r\n[10,20]\r\n");

    // 4. Red-Team Security Hardening Tests
    // (a) Infinite loop killed by Gas Meter
    CHECK(exec({"EVAL", "while true do end", "0"}).find("gas limit exceeded") != std::string::npos);
    // (b) String exponential OOM bomb killed by 4 MiB Memory Cap
    CHECK(exec({"EVAL", "local s = 'A' for i = 1, 30 do s = s .. s end return #s", "0"}).find("memory limit exceeded") != std::string::npos);
    // (c) Cyclic table reference -> 0 leaks under LeakSanitizer (per-VM arena)
    CHECK(exec({"EVAL", "local t = {} t.self = t return 7", "0"}) == ":7\r\n");
    // (d) Infinite recursion killed by Call-Depth Cap
    CHECK(exec({"EVAL", "local function f(n) return f(n + 1) end return f(1)", "0"}).find("stack overflow") != std::string::npos);
    // (e) CVE-2024-31449 bit.band exploit payload -> safely rejected, zero overflow
    CHECK(exec({"EVAL", "local s = string.rep('A', 1024) return bit.band(0xFFFFFFFF, s)", "0"}).find("-ERR") == 0);
    // (f) Sandbox escape attempt (os/io/package do not exist)
    CHECK(exec({"EVAL", "return os.execute('id')", "0"}).find("-ERR") == 0);
    // (g) Recursive EVAL blocked
    CHECK(exec({"EVAL", "return redis.call('EVAL', 'return 1', 0)", "0"}).find("recursive EVAL") != std::string::npos);
    // (h) EVAL_RO blocks writes even for admin
    CHECK(exec({"EVAL_RO", "return redis.call('SET', 'ro_key', 'v')", "0"}).find("read-only") != std::string::npos);
    CHECK(exec({"EVAL_RO", "return redis.call('GET', 'wallet:akash')", "0"}) == "$3\r\n350\r\n");
    // (i) Read-only ACL user CANNOT bypass ACL via Lua redis.call('SET')
    {
        ClientSessionState ro_sess;
        ro_sess.authed = true;
        ro_sess.acl_perms = kAclRead;
        std::string ro_out;
        eng.execute_resp(std::vector<std::string_view>{"EVAL", "return redis.call('SET', 'hack', '1')", "0"}, ro_sess, ro_out);
        CHECK(ro_out.find("NOPERM") != std::string::npos);
    }

    // 5. Multi-thread parallel EVALSHA stress (TSan race-free verification)
    const std::string inc_script = "return redis.call('INCR', KEYS[1])";
    std::string inc_sha = sha1_hex(inc_script);
    CHECK(exec({"SCRIPT", "LOAD", inc_script}) == ("$40\r\n" + inc_sha + "\r\n"));
    {
        std::vector<std::thread> ts;
        for (int t = 0; t < 8; ++t) {
            ts.emplace_back([&, t]() {
                ClientSessionState tsess;
                tsess.authed = true;
                tsess.acl_perms = kAclAll;
                std::string k = "lua_mt_" + std::to_string(t);
                for (int i = 0; i < 100; ++i) {
                    std::string o;
                    eng.execute_resp(std::vector<std::string_view>{"EVALSHA", inc_sha, "1", k}, tsess, o);
                    CHECK(o.starts_with(":"));
                }
            });
        }
        for (auto& th : ts) th.join();
        for (int t = 0; t < 8; ++t) {
            std::string k = "lua_mt_" + std::to_string(t);
            CHECK(exec({"GET", k}) == "$3\r\n100\r\n");
        }
    }

    // SCRIPT FLUSH clears cache -> NOSCRIPT
    CHECK(exec({"SCRIPT", "FLUSH"}) == "+OK\r\n");
    CHECK(exec({"EVALSHA", inc_sha, "1", "k"}).find("NOSCRIPT") != std::string::npos);

    std::cout << "[PASS] test_v4_lua_engine_and_security\n";
}


static void test_v41_bitmaps_hll_vectors() {
    EngineConfig cfg;
    cfg.num_shards = 4;
    Engine eng(cfg);
    ClientSessionState sess;
    sess.authed = true;
    sess.acl_perms = kAclAll;

    auto exec = [&](std::initializer_list<std::string_view> parts) {
        std::vector<std::string_view> svs(parts);
        std::string out;
        eng.execute_resp(svs, sess, out);
        return out;
    };

    // 1. Bitmaps (SETBIT / GETBIT / BITCOUNT + OOM offset guard)
    CHECK(exec({"SETBIT", "bm:active", "7", "1"}) == ":0\r\n");
    CHECK(exec({"SETBIT", "bm:active", "7", "1"}) == ":1\r\n");
    CHECK(exec({"SETBIT", "bm:active", "100", "1"}) == ":0\r\n");
    CHECK(exec({"GETBIT", "bm:active", "7"}) == ":1\r\n");
    CHECK(exec({"GETBIT", "bm:active", "8"}) == ":0\r\n");
    CHECK(exec({"BITCOUNT", "bm:active"}) == ":2\r\n");
    CHECK(exec({"SETBIT", "bm:active", "7", "0"}) == ":1\r\n");
    CHECK(exec({"BITCOUNT", "bm:active"}) == ":1\r\n");
    CHECK(exec({"SETBIT", "bm:active", "999999999999", "1"}).find("-ERR") == 0);

    // 2. HyperLogLog (PFADD / PFCOUNT accuracy on 5,000 unique items)
    for (int i = 0; i < 5000; ++i) {
        std::string u = "user_" + std::to_string(i);
        std::vector<std::string_view> svs{"PFADD", "hll:uv", u};
        std::string o;
        eng.execute_resp(svs, sess, o);
    }
    std::string pfc = exec({"PFCOUNT", "hll:uv"});
    CHECK(pfc.starts_with(":"));
    int64_t est = std::stoll(pfc.substr(1));
    CHECK(est >= 4750 && est <= 5250); // within +-5% (typical < 1%)

    // 3. AVX2 AI Vector Similarity Search (VADD / VSEARCH / VCARD / VDEL)
    CHECK(exec({"VADD", "emb", "doc_cat",  "1.0", "0.0", "0.0", "0.0", "0.0", "0.0", "0.0", "0.0", "0.1"}) == ":1\r\n");
    CHECK(exec({"VADD", "emb", "doc_dog",  "0.9", "0.1", "0.0", "0.0", "0.0", "0.0", "0.0", "0.0", "0.1"}) == ":1\r\n");
    CHECK(exec({"VADD", "emb", "doc_car",  "0.0", "0.0", "1.0", "0.0", "0.0", "0.0", "0.0", "0.0", "0.0"}) == ":1\r\n");
    CHECK(exec({"VCARD", "emb"}) == ":3\r\n");
    // Dimension mismatch rejected cleanly
    CHECK(exec({"VADD", "emb", "bad_dim", "1.0", "2.0"}).find("-ERR") == 0);

    std::string vs = exec({"VSEARCH", "emb", "2", "1.0", "0.0", "0.0", "0.0", "0.0", "0.0", "0.0", "0.0", "0.1"});
    CHECK(vs.starts_with("*4\r\n"));
    CHECK(vs.find("doc_cat") < vs.find("doc_dog"));
    CHECK(vs.find("doc_car") == std::string::npos);

    CHECK(exec({"VDEL", "emb", "doc_cat"}) == ":1\r\n");
    CHECK(exec({"VCARD", "emb"}) == ":2\r\n");

    std::cout << "[PASS] test_v41_bitmaps_hll_vectors\n";
}

int main() {
    std::cout << "Running 0xNB-KV Unit & Stress Suite (SIMD="
              << (OXNB_KV_HAS_AVX2 ? "AVX2" : "Scalar") << ")...\n";
    test_slab_allocator();
    test_swiss_table_scale_and_tombstones();
    test_strings_and_binary_safety();
    test_ttl_and_eviction();
    test_collections_and_wrongtype();
    test_hash_tags_and_scan();
    test_snapshot_and_wal_crash_recovery();
    test_resp_parser_and_auth();
    test_multithread_stress();
    test_advanced_features();
    test_security_and_durability_regressions();
    test_v2_enterprise_features();
    test_v3_server_top_features();
    test_v4_lua_engine_and_security();
    test_v41_bitmaps_hll_vectors();
    std::cout << "ALL 15/15 TEST SUITES PASSED!\n";
    return 0;
}
