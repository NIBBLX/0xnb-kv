# 0xNB-KV (`v2.0.0`)

**Zero-Dependency Pure C++20 Thread-per-Core RESP2/RESP3 Key-Value Engine & Embedded Dual-Mode SDK**  
*Own Every Bit.* · `NIBBLX (0xNB)` · Apache-2.0 License

---

## What's New in `v2.0.0`

- **Performance & Durability Engine:**
  - **Single-Core Zero-Mutex Fast Path (`OptLock`):** Eliminates `std::mutex` overhead on `GET`/`SET` when running single-threaded.
  - **64-Command Pipeline Prefetching:** Prefetches upcoming SwissTable control groups and slots 4 keys ahead into L1 cache.
  - **Group-Commit WAL (`--wal-fsync`):** Batches `fsync()` once per pipeline/recv batch for strict crash durability at high throughput.
  - **Full 17-Opcode CRC32 Binary WAL + Snapshot v2:** Covers Strings, Hash (+ Field TTLs), Lists, Sets, ZSets, Streams, and `EXPIRE`/`PERSIST` with automatic torn-tail truncation and parent-directory `fsync()`.
- **Enterprise Redis-Compatible Features (Pure C++20, Zero External Dependencies):**
  - **Redis Streams:** `XADD`, `XLEN`, `XRANGE`, `XREVRANGE`, `XREAD`, `XDEL` (WAL + Snapshot v2 persistent).
  - **Geospatial Indexing:** 52-bit WGS84 Geohash + Haversine (`GEOADD`, `GEOPOS`, `GEODIST`, `GEOSEARCH` with `M/KM/MI/FT`).
  - **Multi-User ACLs:** `ACL SETUSER`, `ACL DELUSER`, `ACL LIST`, `ACL USERS`, `ACL WHOAMI` with constant-time password verification and `+@read`/`+@write`/`+@admin` enforcement.
  - **Live Primary-Replica Streaming Replication:** `--replicaof <ip> <port>`, `--masterauth <pw>`, `REPLSYNC` (`FULLRESYNC` + real-time mutation stream), `ROLE`, and strict `READONLY` enforcement on replicas.
- **Security Hardening:** Bounded RESP pre-allocation (OOM DoS defense), `64 MiB` client input/output caps, `--maxclients`, `--timeout` Slowloris idle reaper, `MULTI` queue cap (`10,000`), Unix socket `0660`, and strict overflow-safe CLI parsing.

---

## Why 0xNB-KV?

| Feature | Redis 8 | Valkey 8/9 | Dragonfly | **0xNB-KV v2.0.0** |
| :--- | :--- | :--- | :--- | :--- |
| **License** | AGPLv3 / RSALv2 / SSPLv1 | BSD-3 | DSAL (Source-Available) | **100% Apache-2.0** |
| **Core Execution** | Single-threaded | Multi-threaded I/O | Multi-threaded Shared-Nothing | **Thread-per-Core Shared-Nothing** |
| **Metadata Overhead** | ~75–90 B/key | ~50–60 B/key | ~35–43 B/key | **27.81 B/key** (TTL + LFU built-in) |
| **Persistence** | `fork()` COW | `fork()` COW | Fork-less | **Fork-less Snapshot v2 + Group-Commit WAL** |
| **Replication** | Primary-Replica | Dual-Channel | Primary-Replica | **Live Binary/RESP Streaming (`--replicaof`)** |
| **Streams & Geo** | Yes | Yes | Partial | **Yes (`XADD`/`XREAD` + 52-bit `GEOSEARCH`)** |
| **Multi-User ACLs** | Yes | Yes | Partial | **Yes (`ACL SETUSER`/`+@read`/`+@write`)** |
| **Hash-Field TTL** | Yes | Partial | Partial | **Full (`HEXPIRE`/`HPEXPIRE`/`HTTL`/`HPERSIST`)** |
| **Embedded In-Process Mode** | No | No | No | **Yes (C++ / Python SDK)** |

---

## Quick Start

### 1. Build & Verify (6 Gates — 0 Warnings, 0 Leaks, 0 UB, 0 TSan Races)
```bash
make all          # Builds oxnb_kv_server, liboxnb_kv.so, tests, bench
make test         # 12/12 AVX2 unit, security & enterprise suites
make scalar       # 12/12 Scalar (-mno-avx2) parity suite
make asan         # 12/12 ASan + UBSan + LeakSanitizer + oxnb_kv_server_asan
make tsan         # 12/12 ThreadSanitizer (0 data races)
make test-python  # Embedded SDK + Live E2E + Pub/Sub + Tracking + Live Replication
```

### 2. Run Primary & Live Replica
```bash
# Primary (Port 6379, Group-Commit WAL + fsync)
./build/oxnb_kv_server \
  --host 127.0.0.1 --port 6379 --threads 4 \
  --maxmemory 2GB --policy allkeys-lfu \
  --data-dir ./data_primary --wal --wal-fsync \
  --requirepass secret123

# Read-Only Replica (Port 6380, Live Streaming Sync)
./build/oxnb_kv_server \
  --host 127.0.0.1 --port 6380 --threads 4 \
  --data-dir ./data_replica --requirepass secret123 \
  --replicaof 127.0.0.1 6379 --masterauth secret123
```

### 3. Embedded Python SDK (Zero-Copy In-Process)
```python
from python.oxnb_kv import OxnbKV

kv = OxnbKV(num_shards=4)
kv.set("session:101", "active", ttl_ms=60000)
print(kv.get("session:101"))  # b'active'
```

### 4. Docker (Portable `x86-64-v2`)
```bash
docker compose up --build -d
```

---

## Verified Benchmarks

### Local WSL2 Laptop (`G10-5CD449CQXV`, AVX2)
- **RAM Efficiency (`450,000` keys, 16B key + 32B val):** `32.53 MiB` total (**`27.81 Bytes/key`** metadata overhead)
- **Embedded 1-Thread:** `2.05 M SET/sec` (`488.49 ns/op`) | `3.20 M GET/sec` (`312.38 ns/op`)
- **Embedded Multi-Thread Scaling:** `3.05 M` (1T) → `5.05 M` (2T) → `8.07 M` (4T) → **`14.06 M GET/sec`** (8T)
- **Live TCP (`--wal-fsync`, single Python client pipelined):** **`178,541 SET/sec`**
| Live TCP Pipelined (1 Client, RAM-only, 100k batch) | **1.97 M SET/sec** · **2.24 M GET/sec** |
| Live TCP Pipelined (4 Clients, 4 Shards, RAM-only) | **2.40 M SET/sec** · **3.76 M GET/sec** |
| Live 15-Task E2E Scoreboard (`--wal-fsync`, 127.0.0.1:6379) | **15/15 WON** (0 failed, 9,933 durable SET/sec) |

### Intel Xeon Platinum 8481C (2-vCPU VM)
- **Embedded 1-Thread:** `4.52 M SET/sec` (`221.39 ns/op`) | `4.86 M GET/sec` (`205.61 ns/op`)
- **Live TCP Loopback (`P=16`, 4 clients):** `601,847 SET/sec` | `889,765 GET/sec`

---

## Citation
Author: **Akash Patra** (`ORCID: 0009-0002-6774-7734`) · License: **Apache-2.0**
