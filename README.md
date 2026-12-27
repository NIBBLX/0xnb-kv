# 0xNB-KV v3.0.0 — Pure C++20 Server-Top RESP2/RESP3 KV Engine

Zero-dependency, thread-per-core Redis-compatible in-memory Key-Value server & embedded C++/Python SDK engineered for server-class multi-core throughput, ultra-low memory overhead (**27.81 Bytes/key**), and strict crash durability.

## What's New in v3.0.0 (Server-Top Architecture)
- **Zero-Allocation Flat Pipeline Arena:** In-place `std::string_view` RESP parser (`parse_one_append`) + 128-command reusable worker arena with 4-ahead L1 cache prefetching (0 per-command heap allocations).
- **Zero-Copy `GET` Hot Path:** `Shard::get_string_into_resp()` writes RESP2/RESP3 bulk strings directly from Slab memory into the socket output buffer (0 intermediate `std::string` allocations).
- **Lock-Free Atomic Fast-Path Guards:** Eliminates 100% of global broker mutex contention on `GET`/`SET`/`INCR` when `CLIENT TRACKING` and replication are idle.
- **8× Striped Multi-Core Sharding + Linux CPU Core Pinning:** Defaults to `threads * 8` cache-hot shards on multi-core servers (with `1` zero-mutex shard on `--threads 1`), `pthread_setaffinity_np` core pinning, `sendmsg`/`iovec` scatter-gather flushing, direct-to-buffer `recv`, and zero redundant `epoll_ctl` syscalls.
- **Valkey-9-Style Circular Replication Backlog (`PSYNC`):** 4 MiB circular backlog with 40-hex-char `repl_id` and monotonic byte offset — automatic `+CONTINUE` delta resync on replica reconnect without full re-dumps.
- **Full Enterprise Suite:** Redis Streams (`XADD`/`XLEN`/`XRANGE`/`XREVRANGE`/`XREAD`/`XDEL`), 52-bit WGS84 Geospatial (`GEOADD`/`GEOPOS`/`GEODIST`/`GEOSEARCH`), Multi-User Constant-Time ACLs, Live Primary-Replica Streaming Replication, Group-Commit CRC32 WAL, Hash Field-Level TTL, Pub/Sub, RESP3 Client Tracking, and `MULTI`/`EXEC`.

## Quick Start & 6-Gate Verification (0 Warnings, 0 Leaks, 0 UB, 0 TSan Races)
```bash
make all          # Builds oxnb_kv_server, liboxnb_kv.so, tests, bench
make test         # 13/13 AVX2 unit, security, enterprise & v3.0.0 suites
make scalar       # 13/13 Scalar (-mno-avx2) parity suite
make asan         # 13/13 ASan + UBSan + LeakSanitizer + oxnb_kv_server_asan
make tsan         # 13/13 ThreadSanitizer (0 data races)
make test-python  # Embedded SDK + Live E2E + Pub/Sub + Tracking + Live PSYNC Replication
```

### Run Server
```bash
# High-speed RAM-only (4 threads, 32 striped shards, CPU core pinning ON)
./build/oxnb_kv_server --port 6379 --threads 4

# Strict crash-safe durability (Group-Commit WAL + fsync)
./build/oxnb_kv_server --port 6379 --threads 4 --data-dir ./data --wal --wal-fsync

# Live Read-Only Replica with automatic PSYNC delta catch-up
./build/oxnb_kv_server --port 6380 --threads 4 --replicaof 127.0.0.1 6379
```


## Verified Live Benchmarks (`v3.0.0`, AVX2, WSL2 4-Core Laptop)

| Benchmark | Result |
| :--- | :--- |
| **Live TCP Pipelined SET (4 Clients, 32 Shards, RAM-only)** | **4,448,710 ops/sec** (+85.2% vs v2.0.0) |
| **Live TCP Pipelined GET (4 Clients, 32 Shards, RAM-only)** | **4,496,497 ops/sec** (~4.50 M/sec) |
| **Live TCP Pipelined (1 Client, RAM-only)** | **1,984,767 SET/sec** · **2,302,290 GET/sec** |
| **Embedded Multi-Thread Scaling (8 Threads)** | **14.06 M GET/sec** |
| **Memory Metadata Overhead (450k keys)** | **27.81 Bytes/key** (~2–3× lower than Redis) |
| **Live 15-Task E2E Scoreboard (`--wal-fsync`)** | **15/15 WON** (0 failed) |

## Citation
Author: **Akash Patra** (`ORCID: 0009-0002-6774-7734`) · License: **Apache-2.0**
