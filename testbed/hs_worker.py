#!/usr/bin/env python3
"""
One real TLS 1.3 client handshake, measured in-process.

* Key-exchange group comes from OPENSSL_CONF (system_default Groups), so OpenSSL 3.5 can use
  X25519MLKEM768 / MLKEM768 / ... even though Python has no API for groups.
* Bytes are counted exactly by pumping the TLS engine through MemoryBIOs.
* Time = TCP connect + full TLS handshake (what the twin models), excluding process start-up.
Prints one JSON line.
"""
import json, socket, ssl, sys, time

a = json.loads(sys.argv[1])
out = {"ok": False}
try:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(a["ca"])
    ctx.check_hostname = False          # identity is checked by chain verification against the city root
    if a.get("mutual"):
        ctx.load_cert_chain(a["certfile"], a["key"])
    inc, outg = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, outg, server_hostname=a["sni"])
    sent = recv = 0
    t0 = time.perf_counter()
    s = socket.create_connection((a["host"], a["port"]), timeout=30)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    t_tcp = time.perf_counter()
    while True:
        try:
            obj.do_handshake()
            done = True
        except ssl.SSLWantReadError:
            done = False
        data = outg.read()
        if data:
            s.sendall(data); sent += len(data)
        if done:
            break
        chunk = s.recv(65536)
        if not chunk:
            raise ConnectionError("server closed the connection during the handshake")
        recv += len(chunk); inc.write(chunk)
    t1 = time.perf_counter()
    out = {"ok": True, "ms": round((t1 - t0) * 1000, 3), "tcp_ms": round((t_tcp - t0) * 1000, 3),
           "bytes_c": sent, "bytes_s": recv, "bytes": sent + recv, "version": obj.version(), "cipher": obj.cipher()[0],
           "openssl": ssl.OPENSSL_VERSION}
    try:
        s.close()
    except Exception:
        pass
except Exception as e:
    out = {"ok": False, "error": f"{type(e).__name__}: {e}"[:300], "openssl": ssl.OPENSSL_VERSION}
print(json.dumps(out), flush=True)
