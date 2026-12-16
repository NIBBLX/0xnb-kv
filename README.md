# 0xNB-KV (`v1.0.0`)

**Zero-Dependency Pure C++20 Thread-per-Core RESP2/RESP3 Key-Value Engine & Embedded Dual-Mode SDK**  
*Own Every Bit.* · `NIBBLX (0xNB)` · Apache-2.0 License

---

## Why 0xNB-KV?

| Feature | Redis 8 | Valkey 8.1 | Dragonfly v2.1 | **0xNB-KV v1.0.0** |
| :--- | :--- | :--- | :--- | :--- |
| **License** | AGPLv3 / RSALv2 / SSPLv1 | BSD-3 | DSAL (Source-Available) | **100% Apache-2.0** |
| **Core Execution** | Single-threaded | Single-threaded | Multi-threaded Shared-Nothing | **Thread-per-Core Shared-Nothing** |
| **Metadata Overhead** | ~75–90 B/key | ~50–60 B/key | ~35–43 B/key | **27.81 B/key** (TTL+LFU built-in) |
| **Persistence** | `fork()` COW | `fork()` COW | Fork-less | **Fork-less Atomic Snapshot + CRC32 WAL** |
| **RESP3 `CLIENT TRACKING`** | Full | Full | Point-to-point only | **Full (`BCAST` + `PREFIX` + P2P)** |
| **Hash-Field TTL (`HEXPIRE`/`HPTTL`)** | Yes | Partial | Missing `HPERSIST`/`HPTTL` | **Full (`HEXPIRE`/`HPEXPIRE`/`HTTL`/`HPTTL`/`HPERSIST`)** |
| **Embedded In-Process Mode** | No | No | No | **Yes (~205 ns C++ / Python SDK)** |
| **Binary Size** | Multi-MB | Multi-MB | 50+ MB | **280 KB Server / 147 KB `.so`** |

---

## Quick Start

### 1. Build & Verify (5 Gates)
```bash
make all          # Builds build/oxnb_kv_server, build/liboxnb_kv.so, tests, bench
make test         # 10/10 AVX2 unit & stress suites
make scalar       # 10/10 Scalar (-mno-avx2) parity suite
make asan         # 10/10 ASan + UBSan + LeakSanitizer
make test-python  # Embedded Python SDK + Live E2E + Pub/Sub + Tracking + Fuzz
```

### 2. Run the Server (TCP + Unix Socket + Persistence)
```bash
./build/oxnb_kv_server \
  --host 127.0.0.1 --port 6379 \
  --unixsocket /tmp/oxnb.sock \
  --threads 4 --maxmemory 2GB --policy allkeys-lfu \
  --data-dir ./data --wal
```

### 3. Embedded Python SDK (Zero-Copy In-Process)
```python
from python.oxnb_kv import OxnbKV

kv = OxnbKV(num_shards=4)
kv.set("session:101", "active", ttl_ms=60000)
print(kv.get("session:101"))  # b'active'
```

### 4. Docker
```bash
docker compose up --build -d
```

---

## Verified Benchmarks (Intel Xeon Platinum 8481C, 2-vCPU VM)
- **RAM Efficiency (`450,000` keys, 16B key + 32B val):** `32.53 MiB` total (`27.81 Bytes/key` metadata overhead)
- **Embedded 1-Thread:** `4.52 M SET/sec` (`221.39 ns/op`) | `4.86 M GET/sec` (`205.61 ns/op`)
- **Embedded Multi-Thread Scaling (2 vCPUs):** `4.54 M` (1T) → `7.58 M ops/sec` (2T, `1.67x`)
- **Live TCP Loopback (`P=16`, 4 clients):** `601,847 SET/sec` | `889,765 GET/sec`

---

## Citation
Author: **Akash Patra** (`ORCID: 0009-0002-6774-7734`) · License: **Apache-2.0**
