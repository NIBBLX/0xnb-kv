# 0xNB-KV v4.1.0 — Pure C++20 Complete Edition (`0xNB-Lua` + AVX2 Vector Search + Bitmaps + HyperLogLog)

Zero-dependency, thread-per-core Redis-compatible in-memory Key-Value server, hardened clean-room Lua scripting engine (`0xNB-Lua`), AVX2 AI Vector Similarity Search, Bitmaps, HyperLogLog, and embedded C++/Python SDK — engineered for **4.50M+ GET/sec**, **27.81 Bytes/key** memory overhead, and strict crash durability.

## Complete Feature Matrix (v4.1.0 — 0 External Dependencies, Apache-2.0)
- **`0xNB-Lua` Clean-Room Sandboxed Engine (`include/oxnb/kv/lua_engine.hpp`):** `EVAL`, `EVALSHA`, `EVAL_RO`, `EVALSHA_RO` (runs safely on Replicas!), `SCRIPT LOAD`/`EXISTS`/`FLUSH`, FIPS 180-4 SHA-1 cache, `redis.call`/`pcall`, `KEYS`/`ARGV`, bounds-checked `bit.*` (immune to `CVE-2024-31449`), clean-room `cjson.*`, 1M-op gas meter, 4 MiB RAM cap, 64 call-depth cap, and per-VM leak-free arena.
- **AVX2 AI Vector Similarity Search (`include/oxnb/kv/vector_index.hpp`):** `VADD`, `VSEARCH` (AVX2 SIMD cosine top-K with automatic Scalar fallback), `VDEL`, `VCARD` (up to 4,096 dims).
- **Bitmaps & HyperLogLog:** `SETBIT`, `GETBIT`, `BITCOUNT` (with 64 MiB OOM-safe offset cap) + `PFADD`, `PFCOUNT` (16,384-register p=14 HyperLogLog, ~0.81% std error).
- **Server-Top Multi-Core Core:** Zero-alloc flat pipeline arena, zero-copy `GET`, lock-free atomic broker guards, 8× striped shards (`threads * 8`), Linux CPU core pinning (`pthread_setaffinity_np`), `sendmsg`/`iovec` flushing, and Valkey-9-style 4 MiB circular `PSYNC` delta replication backlog.
- **Full Enterprise Suite:** Redis Streams (`XADD`–`XDEL`), 52-bit WGS84 Geospatial (`GEOADD`–`GEOSEARCH`), Multi-User Constant-Time ACLs, Live Primary-Replica Replication, Group-Commit CRC32 WAL, Hash Field-Level TTL, Pub/Sub, RESP3 Client Tracking, and `MULTI`/`EXEC`.

## Verified Live Benchmarks (AVX2, WSL2 4-Core Laptop)

| Benchmark | Result |
| :--- | :--- |
| **Live TCP Pipelined SET (4 Clients, 32 Shards, RAM-only)** | **4,448,710 ops/sec** |
| **Live TCP Pipelined GET (4 Clients, 32 Shards, RAM-only)** | **4,496,497 ops/sec** (~4.50 M/sec) |
| **Live TCP Pipelined (1 Client, RAM-only)** | **1,984,767 SET/sec** · **2,302,290 GET/sec** |
| **Embedded Multi-Thread Scaling (8 Threads)** | **14.06 M GET/sec** |
| **Memory Metadata Overhead (450k keys)** | **27.81 Bytes/key** (~2–3× lower than Redis) |
| **Live 15-Task E2E Scoreboard (`--wal-fsync`)** | **15/15 WON** (0 failed) |

## Quick Start & 6-Gate Verification (15/15 Suites — 0 Warnings, 0 Leaks, 0 UB, 0 TSan Races)
```bash
make all          # Builds oxnb_kv_server, liboxnb_kv.so, tests, bench
make test         # 15/15 AVX2 unit, security, enterprise, 0xNB-Lua, Bitmaps/HLL & Vector suites
make scalar       # 15/15 Scalar (-mno-avx2) parity suite
make asan         # 15/15 ASan + UBSan + LeakSanitizer + oxnb_kv_server_asan
make tsan         # 15/15 ThreadSanitizer (0 data races)
make test-python  # Embedded SDK + Live E2E + 0xNB-Lua + AVX2 Vectors + Bitmaps/HLL + PSYNC
```

## Citation
Author: **Akash Patra** (`ORCID: 0009-0002-6774-7734`) · License: **Apache-2.0**
