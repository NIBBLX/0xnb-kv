# 0xNB-KV (`v4.2.0` — TLS 1.3 + mTLS Hardened Edition)

**Zero-Dependency Pure C++20 Multi-Core RESP2/RESP3 Key-Value, Sandboxed Lua, AVX2 AI Vector, and Optional TLS 1.3 + mTLS Engine**

`Apache-2.0` · `C++20` · `0 External Dependencies (Default)` · `Optional TLS 1.3 + mTLS (make TLS=1)` · `7/7 Verification Gates Passed`

`0xNB-KV` is a clean-room, single-binary C++20 in-memory data store built by **NIBBLX**. Default builds (`make all`) require **zero third-party libraries**; compiling with `make TLS=1` enables native **OpenSSL TLS 1.3 + mutual TLS (mTLS)** and encrypted Primary↔Replica `PSYNC` replication with zero overhead when disabled.

---

## Core Architecture & Features

- **Zero-Allocation Hot Path & Multi-Core Scaling:** Flat-arena RESP2/RESP3 parser, zero-copy `GET` directly from slab memory, `sendmsg`/`iovec` scatter-gather flushing, Linux CPU core pinning, and 8× striped sharding (`--shards`, single zero-mutex shard in 1-thread mode).
- **Compact Memory Layout:** Open-addressed SIMD Swiss table + slab allocator achieving **27.81 Bytes/key metadata overhead** (450,000 keys with 16B key + 32B value fit in **32.53 MiB**).
- **Production TLS 1.3 + Mutual TLS (`v4.2.0`, `make TLS=1`):**
  - Non-blocking `epoll` OpenSSL 3 state machine (`SSL_MODE_ENABLE_PARTIAL_WRITE`, `SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER`, full `SSL_read` drain preventing `SSL_pending` stalls).
  - **Strict TLS 1.3 minimum protocol** by default (rejects TLS 1.0/1.1/1.2 downgrade attacks; optional `--tls-allow-12`), compression & renegotiation disabled (`SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION`), 5-second handshake DoS timeout, and startup cert/key match verification.
  - **TLS-only mode (`--port 0 --tls-port 6379`)**, **mTLS client certificate authentication (`--tls-ca` + `--tls-auth-clients yes`)**, and **encrypted Primary↔Replica `PSYNC` (`--tls-replication`)**.
- **`0xNB-Lua` Clean-Room Sandboxed Scripting Engine:** Pure C++20 lexer/parser/SHA-1 AST cache/arena VM with 1M-op gas meter, 4 MiB RAM cap, 64 recursion cap, zero `os`/`io`/`package`/`debug`, ACL enforcement inside `redis.call`, recursive `EVAL` blocked, and immune to Redis **CVE-2024-31449**.
- **AI Vector Search, Bitmaps & HyperLogLog:** AVX2 SIMD + Scalar cosine top-K (`VADD`/`VSEARCH`/`VDEL`/`VCARD`), 64 MiB OOM-safe Bitmaps (`SETBIT`/`GETBIT`/`BITCOUNT`), and 16K-register HyperLogLog (`PFADD`/`PFCOUNT`, ~1.43% error at 50k items).
- **Enterprise Durability & Replication:** Fork-less snapshots, CRC32 `--wal` / `--wal-fsync` group-commit durability, and 4 MiB circular-backlog `PSYNC` partial-delta replication.

---

## Quick Start

### 1. Default Zero-Dependency Build
```bash
make clean && make all && make test && make test-python
```

### 2. TLS 1.3 + mTLS Build & Security Verification (Requires `libssl-dev`)
```bash
make -B TLS=1 build/oxnb_kv_server
make test-tls
```

### 3. Run TLS-Only mTLS Server & Encrypted Replica
```bash
# Primary (plaintext disabled, strict TLS 1.3 + mTLS)
./build/oxnb_kv_server --port 0 --tls-port 6379 \
  --tls-cert server.crt --tls-key server.key \
  --tls-ca ca.crt --tls-auth-clients yes \
  --data-dir ./data --wal-fsync

# Replica syncing over encrypted mTLS TLS 1.3
./build/oxnb_kv_server --port 0 --tls-port 6380 \
  --tls-cert server.crt --tls-key server.key \
  --tls-ca ca.crt --tls-auth-clients yes \
  --replicaof 127.0.0.1 6379 --tls-replication \
  --tls-client-cert client.crt --tls-client-key client.key
```

---

## Verification Matrix (7/7 Gates Passed)

- **Gate 1–4 (Core):** AVX2 Release, Scalar (`-mno-avx2`), ASan+UBSan+LSan (`detect_leaks=1`), TSan (`setarch x86_64 -R`) — **15/15 suites, 0 warnings, 0 leaks, 0 UB, 0 races**.
- **Gate 5–6 (E2E & Torture):** Embedded Python SDK, Server E2E, Lua DoS/CVE-2024-31449, RESP fuzz, 16-thread hammer + `SIGKILL` `--wal-fsync` recovery.
- **Gate 7 (TLS 1.3 + mTLS + ASan):** Valid TLS 1.3 mTLS client, TLS 1.2 downgrade rejection, missing/untrusted client cert rejection, plaintext/garbage on TLS port fuzzing, and encrypted Primary↔Replica `PSYNC` — verified on both Release and ASan+UBSan+LSan binaries (**0 leaks, 0 UB**).

---

## License

Licensed under the **Apache License 2.0**. See [`LICENSE`](LICENSE) for details.
