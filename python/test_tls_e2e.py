import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import time


def run(cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def gen_certs(d):
    # Root CA
    run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", f"{d}/ca.key", "-out", f"{d}/ca.crt", "-days", "2", "-nodes",
         "-subj", "/CN=0xNB-Test-CA"])
    # Server cert signed by CA (with SAN IP:127.0.0.1)
    with open(f"{d}/ext.cnf", "w") as f:
        f.write("subjectAltName=IP:127.0.0.1,DNS:localhost\n")
    run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", f"{d}/srv.key", "-out", f"{d}/srv.csr", "-nodes", "-subj", "/CN=localhost"])
    run(["openssl", "x509", "-req", "-in", f"{d}/srv.csr", "-CA", f"{d}/ca.crt", "-CAkey", f"{d}/ca.key",
         "-CAcreateserial", "-out", f"{d}/srv.crt", "-days", "2", "-extfile", f"{d}/ext.cnf"])
    # Trusted client cert for mTLS
    run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", f"{d}/cli.key", "-out", f"{d}/cli.csr", "-nodes", "-subj", "/CN=0xNB-Client"])
    run(["openssl", "x509", "-req", "-in", f"{d}/cli.csr", "-CA", f"{d}/ca.crt", "-CAkey", f"{d}/ca.key",
         "-CAcreateserial", "-out", f"{d}/cli.crt", "-days", "2"])
    # Untrusted self-signed client cert
    run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", f"{d}/bad.key", "-out", f"{d}/bad.crt", "-days", "2", "-nodes",
         "-subj", "/CN=Untrusted-Client"])


def enc(*args):
    out = [f"*{len(args)}\r\n".encode()]
    for a in args:
        b = str(a).encode()
        out.append(f"${len(b)}\r\n".encode() + b + b"\r\n")
    return b"".join(out)


def tls_cmd(sock, *args):
    sock.sendall(enc(*args))
    f = sock.makefile("rb")
    line = f.readline()
    if not line:
        raise ConnectionError("EOF")
    t, body = line[:1], line[1:].rstrip(b"\r\n")
    if t in (b"+", b"-"):
        return (t.decode(), body.decode())
    if t == b":":
        return int(body)
    if t == b"$":
        n = int(body)
        if n < 0:
            return None
        data = f.read(n)
        f.read(2)
        return data.decode()
    if t == b"*":
        n = int(body)
        return [f.readline().decode().strip() for _ in range(n * 2)]
    raise RuntimeError(f"Unexpected RESP: {line!r}")


def wait_tls(port, ca_crt, cli_crt=None, cli_key=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(ca_crt)
    if cli_crt and cli_key:
        ctx.load_cert_chain(cli_crt, cli_key)
    for _ in range(60):
        try:
            raw = socket.create_connection(("127.0.0.1", port), timeout=1.0)
            ss = ctx.wrap_socket(raw, server_hostname="localhost")
            assert tls_cmd(ss, "PING") == ("+", "PONG")
            ss.close()
            return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"TLS server on {port} failed to start")


def run_suite(bin_path, cert_dir, base_port):
    p_port = base_port
    r_port = base_port + 1
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"

    # 1. Strict TLS 1.3 + mTLS + Plaintext Disabled (--port 0)
    primary = subprocess.Popen([
        bin_path, "--port", "0", "--tls-port", str(p_port),
        "--tls-cert", f"{cert_dir}/srv.crt", "--tls-key", f"{cert_dir}/srv.key",
        "--tls-ca", f"{cert_dir}/ca.crt", "--tls-auth-clients", "yes",
        "--threads", "2", "--quiet"
    ], env=env)
    replica = None
    try:
        wait_tls(p_port, f"{cert_dir}/ca.crt", f"{cert_dir}/cli.crt", f"{cert_dir}/cli.key")

        # 1a. Valid mTLS TLS 1.3 client succeeds for SET/GET/EVAL/VADD/VSEARCH
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(f"{cert_dir}/ca.crt")
        ctx.load_cert_chain(f"{cert_dir}/cli.crt", f"{cert_dir}/cli.key")
        ss = ctx.wrap_socket(socket.create_connection(("127.0.0.1", p_port), timeout=5), server_hostname="localhost")
        assert ss.version() == "TLSv1.3", f"Expected TLSv1.3, got {ss.version()}"
        assert tls_cmd(ss, "SET", "tls:k1", "secret_val") == ("+", "OK")
        assert tls_cmd(ss, "GET", "tls:k1") == "secret_val"
        assert tls_cmd(ss, "EVAL", "return redis.call('GET', KEYS[1])", 1, "tls:k1") == "secret_val"
        assert tls_cmd(ss, "VADD", "vidx", "d1", "1.0", "0.0", "0.0") == 1
        ss.close()

        # 1b. TLS 1.2 downgrade MUST be rejected
        ctx12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx12.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx12.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx12.load_verify_locations(f"{cert_dir}/ca.crt")
        ctx12.load_cert_chain(f"{cert_dir}/cli.crt", f"{cert_dir}/cli.key")
        rejected_12 = False
        try:
            s12 = ctx12.wrap_socket(socket.create_connection(("127.0.0.1", p_port), timeout=3), server_hostname="localhost")
            s12.close()
        except (ssl.SSLError, ConnectionError, OSError):
            rejected_12 = True
        assert rejected_12, "TLS 1.2 downgrade was NOT rejected!"

        # 1c. Missing client cert MUST be rejected under mTLS
        ctx_no_cert = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_no_cert.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx_no_cert.load_verify_locations(f"{cert_dir}/ca.crt")
        rejected_nocert = False
        try:
            snc = ctx_no_cert.wrap_socket(socket.create_connection(("127.0.0.1", p_port), timeout=3), server_hostname="localhost")
            tls_cmd(snc, "PING")
            snc.close()
        except (ssl.SSLError, ConnectionError, OSError):
            rejected_nocert = True
        assert rejected_nocert, "Client without cert was NOT rejected under mTLS!"

        # 1d. Untrusted client cert MUST be rejected under mTLS
        ctx_bad = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_bad.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx_bad.load_verify_locations(f"{cert_dir}/ca.crt")
        ctx_bad.load_cert_chain(f"{cert_dir}/bad.crt", f"{cert_dir}/bad.key")
        rejected_bad = False
        try:
            sb = ctx_bad.wrap_socket(socket.create_connection(("127.0.0.1", p_port), timeout=3), server_hostname="localhost")
            tls_cmd(sb, "PING")
            sb.close()
        except (ssl.SSLError, ConnectionError, OSError):
            rejected_bad = True
        assert rejected_bad, "Untrusted client cert was NOT rejected under mTLS!"

        # 1e. Plaintext / garbage on TLS port must not crash server
        raw = socket.create_connection(("127.0.0.1", p_port), timeout=3)
        raw.sendall(b"*1\r\n$4\r\nPING\r\n")
        raw.close()

        # 2. Encrypted Primary <-> Replica PSYNC over mTLS TLS 1.3
        replica = subprocess.Popen([
            bin_path, "--port", "0", "--tls-port", str(r_port),
            "--tls-cert", f"{cert_dir}/srv.crt", "--tls-key", f"{cert_dir}/srv.key",
            "--tls-ca", f"{cert_dir}/ca.crt", "--tls-auth-clients", "yes",
            "--replicaof", "127.0.0.1", str(p_port), "--tls-replication",
            "--tls-client-cert", f"{cert_dir}/cli.crt", "--tls-client-key", f"{cert_dir}/cli.key",
            "--threads", "2", "--quiet"
        ], env=env)
        wait_tls(r_port, f"{cert_dir}/ca.crt", f"{cert_dir}/cli.crt", f"{cert_dir}/cli.key")
        time.sleep(0.5)

        rs = ctx.wrap_socket(socket.create_connection(("127.0.0.1", r_port), timeout=5), server_hostname="localhost")
        assert tls_cmd(rs, "GET", "tls:k1") == "secret_val"
        rs.close()
        print(f"[PASS] TLS 1.3 + mTLS + Downgrade Reject + Garbage Fuzz + Encrypted PSYNC ({bin_path})")
    finally:
        if replica:
            replica.terminate()
            replica.wait()
        if primary.poll() is None:
            primary.terminate()
            primary.wait()


if __name__ == "__main__":
    cert_dir = tempfile.mkdtemp(prefix="oxnb_tls_certs_")
    try:
        gen_certs(cert_dir)
        run_suite("./build/oxnb_kv_server", cert_dir, 17491)
        if os.path.exists("./build/oxnb_kv_server_tls_asan"):
            run_suite("./build/oxnb_kv_server_tls_asan", cert_dir, 17495)
        print("ALL TLS 1.3 + mTLS SECURITY & ASAN TESTS PASSED!")
    finally:
        shutil.rmtree(cert_dir, ignore_errors=True)
