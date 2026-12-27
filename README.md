# 0xNB-KV (`v4.1.0` Complete Edition)

**Zero-Dependency Pure C++20 Multi-Core RESP2/RESP3 Key-Value, Sandboxed Lua, and AVX2 AI Vector Engine**

[[https://img.shields.io/badge/License-Apache--2.0-blue.svg]](LICENSE)
[[https://img.shields.io/badge/C%2B%2B-20-00599C.svg]]()
[[https://img.shields.io/badge/External%20Dependencies-0-brightgreen.svg]]()
[[https://img.shields.io/badge/Verification-6%2F6%20Gates%20Passed-success.svg]]()

`0xNB-KV` is a clean-room, single-binary, zero-dependency C++20 in-memory data store built by **NIBBLX**. It combines a shared-nothing Swiss-table + slab-allocated storage core with a hardened clean-room Lua scripting engine (`0xNB-Lua`), AVX2 SIMD vector similarity search, HyperLogLog, Bitmaps, Streams, Geospatial indexing, CRC32 group-commit WAL durability, and circular-backlog `PSYNC` replication — all with **zero third-party libraries**.

---

## Core Architecture & Features

- **Zero-Allocation Hot Path & Multi-Core Scaling:** Flat-arena RESP2/RESP3 parser, zero-copy `GET` serialization directly from slab memory into socket output buffers, `sendmsg`/`iovec` scatter-gather flushing, Linux CPU core pinning, and 8× striped sharding (`--shards`, single zero-mutex shard in 1-thread mode).
- **Compact Memory Layout:** Open-addressed Swiss table + slab allocator achieving **27.81 Bytes/key metadata overhead** (450,000 keys with 16B key + 32B value fit in **32.53 MiB**).
- **`0xNB-Lua` Clean-Room Sandboxed Scripting Engine:**
  - Pure C++20 lexer, recursive-descent parser, FIPS 180-4 SHA-1 compiled AST cache, and leak-free per-VM arena.
  - Supports `EVAL`, `EVALSHA`, `EVAL_RO`, `EVALSHA_RO` (safe on read-only replicas), `SCRIPT LOAD/EXISTS/FLUSH`, `redis.call`/`pcall`, `KEYS`/`ARGV`, `table.*`, `string.*`, `math.*`, `cjson.encode`/`decode`, and bounds-checked `bit.*`.
  - **Hardened Sandbox:** 1M-op gas meter (terminates infinite loops), 4 MiB per-VM RAM cap (blocks string-concatenation memory bombs), 64 call-depth & parse-depth caps, zero `os`/`io`/`package`/`debug` exposure, ACL enforcement inside `redis.call`, recursive `EVAL` blocked, and immune to Redis **CVE-2024-31449** (`bit.tohex` stack overflow).
- **AI Vector Similarity Search (`AVX2` + Scalar Fallback):** `VADD`, `VSEARCH` (AVX2 SIMD cosine top-K with automatic non-AVX2 scalar fallback), `VDEL`, `VCARD` (up to 4,096 dimensions, with NaN/Inf and dimension-mismatch validation).
- **Probabilistic & Bit-Level Structures:**
  - **Bitmaps:** `SETBIT`, `GETBIT`, `BITCOUNT` with a strict 64 MiB OOM-safe bit-offset cap.
  - **HyperLogLog:** `PFADD`, `PFCOUNT` (16,384 registers, `p = 14`, 16 KiB fixed memory, SplitMix64 + LinearCounting, ~0.81% theoretical standard error).
- **Full Data Structures & Enterprise Primitives:** Strings, Lists, Hashes, Sets, Sorted Sets, Streams, Geospatial (`GEO*`), Pub/Sub, `CLIENT TRACKING`, `MULTI`/`EXEC` transactions, ACLs + `--requirepass`, eviction policies (`allkeys-lru`, `volatile-lru`, `allkeys-lfu`, `volatile-lfu`, `noeviction`), fork-less snapshots, CRC32 `--wal` / `--wal-fsync` group-commit durability, and 4 MiB circular `PSYNC` partial-delta replication (`+CONTINUE` / `+FULLRESYNC`).
- **Embedded C++ / C ABI & Python SDK:** Build `liboxnb_kv.so` for direct in-process embedding without TCP overhead.

---

## Live Verified Benchmarks (`WSL2`, `g++ -O3 -march=native`, AVX2)

Measured directly on live WSL2 hardware (`G10-5CD449CQXV`, 4 threads / 32 shards, AVX2):

### 1. Embedded C++ Core (`./build/bench_kv`, 450,000 keys, 16B key + 32B value)
| Workload | Throughput | Latency / Notes |
| :--- | ---: | :--- |
| **1-Thread SET** | **1.81 M ops/sec** | 552.07 ns/op |
| **1-Thread GET** | **2.78 M ops/sec** | 359.60 ns/op (450,000 hits) |
| **2-Thread GET** | **4.09 M ops/sec** | Shared-nothing scaling |
| **4-Thread GET** | **8.77 M ops/sec** | Shared-nothing scaling |
| **8-Thread GET** | **8.91 M ops/sec** | Shared-nothing scaling |
| **Memory Footprint** | **32.53 MiB** | **27.81 Bytes/key** metadata overhead |

### 2. Live TCP Server Throughput (`build/oxnb_kv_server`, 4 threads / 32 shards)
| Workload | Client Driver | Verified Throughput |
| :--- | :--- | ---: |
| **TCP SET (4-client pipelined)** | Native multi-client benchmark | **4,448,710 ops/sec** |
| **TCP GET (4-client pipelined)** | Native multi-client benchmark | **4,496,497 ops/sec** |
| **TCP SET (4T × 128 pipe)** | Pure Python `threading` client | **369,294 ops/sec** |
| **TCP GET (4T × 128 pipe)** | Pure Python `threading` client | **387,899 ops/sec** |
| **TCP `EVALSHA` (4T × 64 pipe)** | Pure Python `threading` client | **198,722 ops/sec** |
| **TCP `VSEARCH` (32-dim × 500 vecs, top-5)** | Pure Python `threading` client | **28,625 ops/sec** |

---

## Verification & Red-Team Torture Matrix (Live-Verified)

Every release is verified with `-Wall -Wextra -Werror` across **6 compiler/sanitizer gates** plus a **5-stage ASan+UBSan+LSan live red-team torture suite**:

| Gate / Torture Check | Result | Verified Details |
| :--- | :---: | :--- |
| **AVX2 Release (`-O3 -march=native`)** | PASS | 15/15 unit & integration suites, 0 warnings |
| **Scalar Fallback (`-mno-avx2`)** | PASS | 15/15 suites (full portability without AVX2) |
| **ASan + UBSan + LSan (`detect_leaks=1`)** | PASS | 15/15 suites, 0 leaks, 0 UB, 0 heap errors |
| **ThreadSanitizer (`setarch x86_64 -R`)** | PASS | 15/15 suites, 0 data races |
| **Python E2E + Embedded SDK** | PASS | 3/3 suites (Pub/Sub, Tracking, Lua, Vectors, PSYNC, Geo, Streams) |
| **Lua DoS, Sandbox & CVE-2024-31449 (ASan)** | PASS | Infinite loop, RAM bomb, recursion bomb, `os`/`io`/`debug`, recursive `EVAL`, `bit.tohex` blocked; `bit.lshift` UB-free |
| **RESP Fuzzing & 1-Byte TCP Drip-Feed (ASan)** | PASS | Malformed headers, negative/giant lengths, 2 KiB random garbage, 1-byte drip-feed survived cleanly |
| **Bitmaps OOM Cap & 50K HyperLogLog (ASan)** | PASS | Huge offset rejected cleanly; 50,000 unique items estimated at `50,713` (**1.43% error**) |
| **AVX2 Vector Search 128-dim × 1,000 (ASan)** | PASS | Exact top-1 match, dim-mismatch & NaN rejected, `VDEL`/`VCARD` exact |
| **16-Thread Hammer + `PSYNC` + `SIGKILL` WAL (ASan)** | PASS | 16 concurrent threads, live replica parity, hard `SIGKILL` + `--wal-fsync` zero-loss recovery |

---

## Quick Start

### Build & Run All Verification Gates
```bash
make clean
make all
make test          # AVX2 15/15 suites
make scalar        # Non-AVX2 scalar 15/15 suites
make asan          # ASan + UBSan + LSan (tests + server)
make test-python   # End-to-end server & Python SDK tests
make bench         # Embedded C++ benchmark
```

*(Note: On modern Linux kernels with high-entropy ASLR, run ThreadSanitizer with `setarch x86_64 -R ./build/test_kv_tsan`.)*

### Start the Server
```bash
# High-throughput multi-core server (4 threads, 32 shards)
./build/oxnb_kv_server --host 127.0.0.1 --port 6379 --threads 4 --shards 32

# Strict durability mode with CRC32 group-commit WAL
./build/oxnb_kv_server --port 6379 --threads 4 --data-dir ./data --wal-fsync

# Live read-only replica with PSYNC delta resync
./build/oxnb_kv_server --port 6380 --threads 2 --replicaof 127.0.0.1 6379
```

### Example Commands (Any Redis / RESP2 / RESP3 Client)
```bash
# Sandboxed 0xNB-Lua
EVAL "return redis.call('INCR', KEYS[1])" 1 visits

# AVX2 Cosine Vector Search
VADD embeddings doc_1 0.98 0.12 0.05 0.01
VSEARCH embeddings 5 1.0 0.1 0.0 0.0

# Bitmaps & HyperLogLog
SETBIT active:2026-12-28 4096 1
BITCOUNT active:2026-12-28
PFADD unique:visitors user_1 user_2 user_3
PFCOUNT unique:visitors
```

---

## CLI Options

| Flag | Description |
| :--- | :--- |
| `--host <ip>` | Bind IP address (default: `127.0.0.1`) |
| `--port <port>` | TCP port (default: `6379`) |
| `--unixsocket <path>` | Optional Unix domain socket path |
| `--threads <n>` | Worker threads (default: `hardware_concurrency`) |
| `--shards <n>` | Explicit shard count (default: `1` for 1T, `threads * 8` multi-core) |
| `--maxmemory <size>` | Memory limit, e.g. `512MB`, `4GB` (default: unlimited) |
| `--policy <p>` | `allkeys-lru`, `volatile-lru`, `allkeys-lfu`, `volatile-lfu`, `noeviction` |
| `--requirepass <pw>` | Password for `AUTH` (or `OXNB_KV_PASS` env var) |
| `--data-dir <dir>` | Directory for fork-less snapshots & WAL |
| `--wal` / `--wal-fsync` | Enable CRC32 WAL / strict group-commit `fsync()` |
| `--replicaof <ip> <port>` | Run as live read-only replica of a primary node |
| `--masterauth <pw>` | Password for authenticating replica to primary |
| `--no-pin-cores` | Disable Linux CPU core affinity pinning |
| `--quiet` | Suppress startup banner |

---

## Repository Layout

```text
0xnb-kv/
├── include/oxnb/kv/
│   ├── engine.hpp          # Core command dispatcher, replication, WAL, pub/sub
│   ├── shard.hpp           # Shared-nothing shard, zero-copy RESP GET, data types
│   ├── lua_engine.hpp      # Clean-room hardened 0xNB-Lua VM, compiler & SHA-1 cache
│   ├── vector_index.hpp    # AVX2 SIMD + scalar cosine vector index
│   ├── swiss_table.hpp     # Open-addressed SIMD Swiss hash table
│   ├── slab_allocator.hpp  # Low-fragmentation slab allocator
│   ├── resp.hpp            # Zero-allocation flat-arena RESP2/RESP3 parser & writer
│   ├── acl.hpp             # Role & command-level ACL engine
│   └── geo.hpp             # Geohash & spatial radius queries
├── src/
│   ├── oxnb_kv_server.cpp  # epoll multi-threaded TCP/Unix server
│   └── c_api.cpp           # C ABI shared library (liboxnb_kv.so)
├── tests/test_kv.cpp       # 15-suite C++20 verification harness
├── python/                 # Embedded Python SDK & end-to-end test suite
├── bench/bench_kv.cpp      # Embedded single & multi-thread benchmark
├── Makefile
├── Dockerfile
└── docker-compose.yml
```

---

## License

Licensed under the **Apache License 2.0**. See [`LICENSE`](LICENSE) for details.
