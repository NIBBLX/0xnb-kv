import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oxnb_kv import OxnbKV


def resp_cmd(*parts: str) -> bytes:
    out = f"*{len(parts)}\r\n".encode()
    for p in parts:
        b = p.encode("utf-8") if isinstance(p, str) else p
        out += f"${len(b)}\r\n".encode() + b + b"\r\n"
    return out


def recv_line(sock: socket.socket) -> bytes:
    buf = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("EOF")
        buf.extend(ch)
        if len(buf) >= 2 and buf[-2:] == b"\r\n":
            return bytes(buf[:-2])


def read_resp(sock: socket.socket):
    line = recv_line(sock)
    prefix = chr(line[0])
    body = line[1:]
    if prefix == "+":
        return ("simple", body.decode())
    if prefix == "-":
        return ("error", body.decode())
    if prefix == ":":
        return ("int", int(body))
    if prefix == "$":
        n = int(body)
        if n == -1:
            return ("bulk", None)
        data = bytearray()
        while len(data) < n + 2:
            chunk = sock.recv(n + 2 - len(data))
            if not chunk:
                raise ConnectionError("EOF in bulk")
            data.extend(chunk)
        return ("bulk", bytes(data[:n]))
    if prefix == "*":
        n = int(body)
        return ("array", [read_resp(sock) for _ in range(n)])
    if prefix == ">":
        n = int(body)
        return ("push", [read_resp(sock) for _ in range(n)])
    if prefix == "%":
        n = int(body)
        return ("map", [(read_resp(sock), read_resp(sock)) for _ in range(n)])
    if prefix == "_":
        return ("null", None)
    raise ValueError(f"Unknown RESP prefix: {line!r}")


def test_embedded_sdk():
    kv = OxnbKV(num_shards=2)
    assert kv.set("hello", "world")
    assert kv.get("hello") == b"world"
    assert kv.dbsize() == 1
    assert kv.memory_bytes() > 0
    assert kv.delete("hello")
    assert kv.get("hello") is None
    assert kv.dbsize() == 0
    print("[PASS] Embedded Python SDK")


def test_server_e2e_and_fuzz():
    data_dir = tempfile.mkdtemp(prefix="oxnb_kv_e2e_")
    server_bin = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build", "oxnb_kv_server")
    port = 16379
    pw = "test_secret_0xNB"

    proc = subprocess.Popen(
        [server_bin, "--host", "127.0.0.1", "--port", str(port),
         "--threads", "2", "--requirepass", pw, "--data-dir", data_dir, "--wal", "--quiet"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        # Wait for ready
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1.0) as s:
                    break
            except OSError:
                time.sleep(0.05)

        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
            # 1. Auth enforcement
            s.sendall(resp_cmd("PING"))
            t, v = read_resp(s)
            assert t == "error" and "NOAUTH" in v

            s.sendall(resp_cmd("AUTH", "wrong"))
            t, v = read_resp(s)
            assert t == "error" and "WRONGPASS" in v

            s.sendall(resp_cmd("AUTH", pw))
            assert read_resp(s) == ("simple", "OK")

            # 2. HELLO 3 + String/Hash/List/Set/ZSet
            s.sendall(resp_cmd("HELLO", "3"))
            t, v = read_resp(s)
            assert t == "map" and len(v) == 5

            s.sendall(resp_cmd("SET", "k1", "v1"))
            assert read_resp(s) == ("simple", "OK")
            s.sendall(resp_cmd("GET", "k1"))
            assert read_resp(s) == ("bulk", b"v1")

            s.sendall(resp_cmd("HSET", "h1", "a", "1", "b", "2"))
            assert read_resp(s) == ("int", 2)
            s.sendall(resp_cmd("ZADD", "z1", "10", "u1", "5", "u2"))
            assert read_resp(s) == ("int", 2)
            s.sendall(resp_cmd("ZRANGE", "z1", "0", "-1"))
            assert read_resp(s) == ("array", [("bulk", b"u2"), ("bulk", b"u1")])

            # 3. Pipelining (64 commands in one packet)
            pipe = b"".join(resp_cmd("SET", f"p:{i}", f"val:{i}") for i in range(64))
            s.sendall(pipe)
            for _ in range(64):
                assert read_resp(s) == ("simple", "OK")

            # 4. Persistence SAVE
            s.sendall(resp_cmd("SAVE"))
            assert read_resp(s) == ("simple", "OK")

        # 5. Hostile fuzzing: malformed RESP & huge bulk length
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as fs:
            fs.sendall(b"*abc\r\n")
            t, v = read_resp(fs)
            assert t == "error"

        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as fs:
            fs.sendall(b"*1\r\n$9999999999\r\n")
            t, v = read_resp(fs)
            assert t == "error"

        # 6. Concurrent multi-client TCP stress
        errors = []
        def client_worker(cid: int):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=3.0) as cs:
                    cs.sendall(resp_cmd("AUTH", pw))
                    assert read_resp(cs) == ("simple", "OK")
                    for i in range(100):
                        cs.sendall(resp_cmd("SET", f"c:{cid}:{i}", str(i)))
                        assert read_resp(cs) == ("simple", "OK")
                        cs.sendall(resp_cmd("GET", f"c:{cid}:{i}"))
                        assert read_resp(cs) == ("bulk", str(i).encode())
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=client_worker, args=(c,)) for c in range(6)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        assert not errors, f"Concurrent TCP errors: {errors}"

        # 7. Restart server and verify snapshot + WAL persistence
        proc.terminate()
        proc.wait(timeout=5)
        proc = subprocess.Popen(
            [server_bin, "--host", "127.0.0.1", "--port", str(port),
             "--threads", "2", "--requirepass", pw, "--data-dir", data_dir, "--wal", "--quiet"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1.0) as s:
                    break
            except OSError:
                time.sleep(0.05)

        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
            s.sendall(resp_cmd("AUTH", pw))
            assert read_resp(s) == ("simple", "OK")
            s.sendall(resp_cmd("GET", "k1"))
            assert read_resp(s) == ("bulk", b"v1")
            s.sendall(resp_cmd("GET", "c:5:99"))
            assert read_resp(s) == ("bulk", b"99")

        # 8. Pub/Sub + RESP3 CLIENT TRACKING (BCAST + PREFIX) + MULTI/EXEC + Unix Socket
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sub_s, \
             socket.create_connection(("127.0.0.1", port), timeout=3.0) as pub_s:
            sub_s.sendall(resp_cmd("HELLO", "3", "AUTH", "default", pw))
            assert read_resp(sub_s)[0] == "map"
            pub_s.sendall(resp_cmd("AUTH", pw))
            assert read_resp(pub_s) == ("simple", "OK")

            sub_s.sendall(resp_cmd("SUBSCRIBE", "news"))
            assert read_resp(sub_s) == ("push", [("bulk", b"subscribe"), ("bulk", b"news"), ("int", 1)])

            sub_s.sendall(resp_cmd("CLIENT", "TRACKING", "ON", "BCAST", "PREFIX", "user:"))
            assert read_resp(sub_s) == ("simple", "OK")

            pub_s.sendall(resp_cmd("PUBLISH", "news", "hello_0xNB"))
            assert read_resp(pub_s) == ("int", 1)
            assert read_resp(sub_s) == ("push", [("bulk", b"message"), ("bulk", b"news"), ("bulk", b"hello_0xNB")])

            pub_s.sendall(resp_cmd("SET", "user:42", "akash"))
            assert read_resp(pub_s) == ("simple", "OK")
            assert read_resp(sub_s) == ("push", [("bulk", b"invalidate"), ("array", [("bulk", b"user:42")])])

            # MULTI/EXEC over TCP
            pub_s.sendall(resp_cmd("MULTI"))
            assert read_resp(pub_s) == ("simple", "OK")
            pub_s.sendall(resp_cmd("SET", "tx:1", "10"))
            assert read_resp(pub_s) == ("simple", "QUEUED")
            pub_s.sendall(resp_cmd("INCR", "tx:1"))
            assert read_resp(pub_s) == ("simple", "QUEUED")
            pub_s.sendall(resp_cmd("EXEC"))
            assert read_resp(pub_s) == ("array", [("simple", "OK"), ("int", 11)])

        # 9. Security Regressions: *1048576 OOM DoS defense + strict AUTH username
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
            s.sendall(b"*1048576\r\n")
            time.sleep(0.05)
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
            s.sendall(resp_cmd("AUTH", "notdefault", pw))
            res = read_resp(s)
            assert res[0] == "error" and "WRONGPASS" in res[1], res
            s.sendall(resp_cmd("AUTH", "default", pw))
            assert read_resp(s) == ("simple", "OK")
            s.sendall(resp_cmd("PING"))
            assert read_resp(s) == ("simple", "PONG")

        print("[PASS] Server E2E + Pub/Sub + CLIENT TRACKING + MULTI/EXEC + Fuzz + Crash Reload + Security")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(data_dir, ignore_errors=True)



def test_v2_replication_and_enterprise():
    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    srv_bin = os.environ.get("OXNB_SERVER_BIN", os.path.join(root_dir, "build", "oxnb_kv_server"))
    p_port = 16480
    r_port = 16481
    pw = "repl_secret_v2"
    p_dir = tempfile.mkdtemp(prefix="oxnb_primary_")
    r_dir = tempfile.mkdtemp(prefix="oxnb_replica_")
    primary = subprocess.Popen(
        [srv_bin, "--host", "127.0.0.1", "--port", str(p_port), "--threads", "2",
         "--data-dir", p_dir, "--wal", "--wal-fsync", "--requirepass", pw, "--quiet"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    replica = None
    try:
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", p_port), timeout=0.2): break
            except OSError: time.sleep(0.05)

        # Write pre-sync data to Primary (String, Geo, Stream)
        with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
            s.sendall(resp_cmd("AUTH", "default", pw))
            assert read_resp(s) == ("simple", "OK")
            s.sendall(resp_cmd("SET", "pre_sync", "hello_primary"))
            assert read_resp(s) == ("simple", "OK")
            s.sendall(resp_cmd("GEOADD", "geo:hub", "85.3096", "23.3441", "Ranchi"))
            assert read_resp(s) == ("int", 1)
            s.sendall(resp_cmd("XADD", "s:log", "100-0", "msg", "boot"))
            assert read_resp(s) == ("bulk", b"100-0")

        # Start Replica pointing at Primary
        replica = subprocess.Popen(
            [srv_bin, "--host", "127.0.0.1", "--port", str(r_port), "--threads", "2",
             "--data-dir", r_dir, "--requirepass", pw,
             "--replicaof", "127.0.0.1", str(p_port), "--masterauth", pw, "--quiet"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", r_port), timeout=0.2): break
            except OSError: time.sleep(0.05)

        # Wait briefly for FULLRESYNC, then send live mutation to Primary
        time.sleep(0.2)
        with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as ps:
            ps.sendall(resp_cmd("AUTH", "default", pw))
            assert read_resp(ps) == ("simple", "OK")
            ps.sendall(resp_cmd("SET", "live_key", "streamed_realtime"))
            assert read_resp(ps) == ("simple", "OK")
            ps.sendall(resp_cmd("ROLE"))
            role = read_resp(ps)
            assert role[0] == "array" and role[1][0] == ("bulk", b"master") and role[1][1][1] >= 1, role

        # Verify Replica has BOTH pre-sync AND live-streamed data, and rejects client writes (READONLY)
        time.sleep(0.2)
        with socket.create_connection(("127.0.0.1", r_port), timeout=3.0) as rs:
            rs.sendall(resp_cmd("AUTH", "default", pw))
            assert read_resp(rs) == ("simple", "OK")
            rs.sendall(resp_cmd("GET", "pre_sync"))
            assert read_resp(rs) == ("bulk", b"hello_primary")
            rs.sendall(resp_cmd("GET", "live_key"))
            assert read_resp(rs) == ("bulk", b"streamed_realtime")
            rs.sendall(resp_cmd("XLEN", "s:log"))
            assert read_resp(rs) == ("int", 1)
            rs.sendall(resp_cmd("SET", "illegal", "write"))
            ro_err = read_resp(rs)
            assert ro_err[0] == "error" and "READONLY" in ro_err[1], ro_err
            rs.sendall(resp_cmd("ROLE"))
            rrole = read_resp(rs)
            assert rrole[0] == "array" and rrole[1][0] == ("bulk", b"slave"), rrole

        # v3.0.0: Verify HELLO 3 reports 3.0.0 and PSYNC +CONTINUE partial delta resync works live!
        with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as ps:
            ps.sendall(resp_cmd("AUTH", "default", pw))
            assert read_resp(ps) == ("simple", "OK")
            ps.sendall(resp_cmd("HELLO", "3"))
            h_raw = ps.recv(4096)
            assert b"4.1.0" in h_raw, f"Expected 3.0.0 in HELLO: {h_raw}"

        # Raw PSYNC partial delta resync test on primary
        with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as ps1:
            ps1.sendall(resp_cmd("AUTH", "default", pw) + resp_cmd("REPLSYNC"))
            init_blob = ps1.recv(65536)
            assert b"+FULLRESYNC " in init_blob, f"Expected +FULLRESYNC: {init_blob}"
            hdr_line = [l for l in init_blob.split(b"\r\n") if l.startswith(b"+FULLRESYNC ")][0].decode()
            _, rid, roff = hdr_line.split(" ")

        # Write a new key while disconnected, then reconnect with PSYNC <rid> <roff>
        with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as pw_s:
            pw_s.sendall(resp_cmd("AUTH", "default", pw))
            assert read_resp(pw_s) == ("simple", "OK")
            pw_s.sendall(resp_cmd("SET", "psync_delta_k", "delta_ok_v3"))
            assert read_resp(pw_s) == ("simple", "OK")

        with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as ps2:
            ps2.sendall(resp_cmd("AUTH", "default", pw) + resp_cmd("PSYNC", rid, roff))
            cont_blob = ps2.recv(65536)
            assert b"+CONTINUE " in cont_blob and b"psync_delta_k" in cont_blob, f"PSYNC CONTINUE failed: {cont_blob}"

        # v4.0.0: Live 0xNB-Lua EVAL on Primary -> replicated to Replica + Replica EVAL_RO + Gas Bomb Defense
        with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as ps:
            ps.sendall(resp_cmd("AUTH", "default", pw))
            assert read_resp(ps) == ("simple", "OK")
            ps.sendall(resp_cmd("EVAL", "redis.call('SET', KEYS[1], ARGV[1]) return tonumber(ARGV[1]) * 2", "1", "lua_repl_k", "21"))
            assert read_resp(ps) == ("int", 42)
            # Red-team infinite loop killed immediately without freezing server
            ps.sendall(resp_cmd("EVAL", "while true do end", "0"))
            g_err = read_resp(ps)
            assert g_err[0] == "error" and "gas limit" in g_err[1], g_err

        time.sleep(0.2)
        with socket.create_connection(("127.0.0.1", r_port), timeout=3.0) as rs:
            rs.sendall(resp_cmd("AUTH", "default", pw))
            assert read_resp(rs) == ("simple", "OK")
            # Replica received Lua write and allows EVAL_RO, blocks write EVAL
            rs.sendall(resp_cmd("EVAL_RO", "return redis.call('GET', KEYS[1])", "1", "lua_repl_k"))
            assert read_resp(rs) == ("bulk", b"21")
            rs.sendall(resp_cmd("EVAL", "return 1", "0"))
            r_err = read_resp(rs)
            assert r_err[0] == "error" and "READONLY" in r_err[1], r_err

        # v4.1.0: Live Bitmaps + HyperLogLog + AVX2 Vector Similarity Search
        with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as ps:
            ps.sendall(resp_cmd("AUTH", "default", pw))
            assert read_resp(ps) == ("simple", "OK")
            ps.sendall(resp_cmd("SETBIT", "live_bm", "42", "1"))
            assert read_resp(ps) == ("int", 0)
            ps.sendall(resp_cmd("BITCOUNT", "live_bm"))
            assert read_resp(ps) == ("int", 1)
            ps.sendall(resp_cmd("PFADD", "live_hll", "u1", "u2", "u3", "u1"))
            assert read_resp(ps) == ("int", 1)
            ps.sendall(resp_cmd("PFCOUNT", "live_hll"))
            assert read_resp(ps) == ("int", 3)
            ps.sendall(resp_cmd("VADD", "live_vec", "a", "1", "0", "0"))
            assert read_resp(ps) == ("int", 1)
            ps.sendall(resp_cmd("VADD", "live_vec", "b", "0", "1", "0"))
            assert read_resp(ps) == ("int", 1)
            ps.sendall(resp_cmd("VSEARCH", "live_vec", "1", "0.99", "0.01", "0"))
            vres = read_resp(ps)
            assert vres[0] == "array" and vres[1][0] == ("bulk", b"a"), vres

        print("[PASS] v4.1.0 Complete: 0xNB-Lua + AVX2 Vectors + Bitmaps + HLL + PSYNC + Streams + Geo + Security")
    finally:
        for p in (replica, primary):
            if p:
                p.terminate()
                try: p.wait(timeout=5)
                except subprocess.TimeoutExpired: p.kill()
        shutil.rmtree(p_dir, ignore_errors=True)
        shutil.rmtree(r_dir, ignore_errors=True)


if __name__ == "__main__":
    test_embedded_sdk()
    test_server_e2e_and_fuzz()
    test_v2_replication_and_enterprise()
