#include "oxnb/kv/engine.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace oxnb::kv;

static void bench_embedded_1t(size_t n_keys) {
    Shard shard;
    std::vector<std::string> keys;
    keys.reserve(n_keys);
    for (size_t i = 0; i < n_keys; ++i) {
        char buf[24];
        int len = std::snprintf(buf, sizeof(buf), "key:%012zu", i);
        keys.emplace_back(buf, static_cast<size_t>(len));
    }
    const std::string val(32, 'x'); // 16B key + 32B val = 48B raw payload

    uint64_t t0 = now_ns();
    for (size_t i = 0; i < n_keys; ++i) {
        shard.set_string(keys[i], val);
    }
    uint64_t t1 = now_ns();
    double set_sec = static_cast<double>(t1 - t0) / 1e9;

    size_t hits = 0;
    uint64_t t2 = now_ns();
    for (size_t i = 0; i < n_keys; ++i) {
        auto v = shard.get_sv(keys[i]);
        if (v.has_value()) ++hits;
    }
    uint64_t t3 = now_ns();
    double get_sec = static_cast<double>(t3 - t2) / 1e9;

    size_t payload_bytes = n_keys * (16 + 32);
    size_t used_mem = shard.memory_bytes();
    double overhead_per_key = static_cast<double>(used_mem - payload_bytes) / static_cast<double>(n_keys);

    std::cout << std::fixed << std::setprecision(2);
    std::cout << "=== Embedded 1-Thread (" << n_keys << " keys, 16B key + 32B val) ===\n";
    std::cout << "  SIMD: " << (OXNB_KV_HAS_AVX2 ? "AVX2 (32-wide)" : "Scalar") << "\n";
    std::cout << "  SET:  " << (static_cast<double>(n_keys) / set_sec) / 1e6 << " M ops/sec ("
              << (static_cast<double>(t1 - t0) / static_cast<double>(n_keys)) << " ns/op)\n";
    std::cout << "  GET:  " << (static_cast<double>(n_keys) / get_sec) / 1e6 << " M ops/sec ("
              << (static_cast<double>(t3 - t2) / static_cast<double>(n_keys)) << " ns/op, hits=" << hits << ")\n";
    std::cout << "  RAM:  " << (static_cast<double>(used_mem) / (1024.0 * 1024.0)) << " MiB total | "
              << overhead_per_key << " Bytes/key metadata overhead\n";
}

static void bench_embedded_mt(size_t n_keys_per_thread, uint32_t max_threads) {
    std::cout << "\n=== Embedded Multi-Thread Shared-Nothing Scaling ===\n";
    const std::string val(32, 'x');
    for (uint32_t t = 1; t <= max_threads; t *= 2) {
        EngineConfig cfg;
        cfg.num_shards = t;
        Engine eng(cfg);

        // Pre-generate keys routed strictly to each thread's local shard via {hash_tag}
        std::vector<std::vector<std::string>> thread_keys(t);
        for (uint32_t tid = 0; tid < t; ++tid) {
            // Find a hash tag that maps to shard `tid`
            std::string tag = "s0";
            for (int probe = 0; probe < 10000; ++probe) {
                std::string cand = "{"; cand += std::to_string(probe); cand.push_back('}');
                if (shard_for_key(cand, t) == tid) {
                    tag = cand;
                    break;
                }
            }
            thread_keys[tid].reserve(n_keys_per_thread);
            for (size_t i = 0; i < n_keys_per_thread; ++i) {
                std::string k = tag + ":k:" + std::to_string(i);
                eng.set(k, val);
                thread_keys[tid].push_back(std::move(k));
            }
        }

        uint64_t t0 = now_ns();
        std::vector<std::thread> workers;
        for (uint32_t tid = 0; tid < t; ++tid) {
            workers.emplace_back([&, tid]() {
                std::string buf;
                buf.reserve(64);
                for (const auto& k : thread_keys[tid]) {
                    if (!eng.get_into(k, buf)) std::abort();
                }
            });
        }
        for (auto& w : workers) w.join();
        uint64_t t1 = now_ns();
        double sec = static_cast<double>(t1 - t0) / 1e9;
        double total_ops = static_cast<double>(t) * static_cast<double>(n_keys_per_thread);
        std::cout << "  " << t << " Thread(s) GET: " << (total_ops / sec) / 1e6 << " M ops/sec\n";
    }
}

int main() {
    uint32_t hw = std::max(1U, std::thread::hardware_concurrency());
    bench_embedded_1t(450000); // ~85.8% SwissTable load factor
    bench_embedded_mt(250000, hw);
    return 0;
}
