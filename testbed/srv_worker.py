#!/usr/bin/env python3
"""TLS 1.3 server for one twin link. Group comes from OPENSSL_CONF (system_default Groups)."""
import json, socket, ssl, sys, threading

a = json.loads(sys.argv[1])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(a["certfile"], a["key"])
if a.get("mutual"):
    ctx.load_verify_locations(a["ca"])
    ctx.verify_mode = ssl.CERT_REQUIRED
ctx.num_tickets = 0  # no post-handshake session tickets: keeps the measured flight equal to the handshake
srv = socket.create_server(("0.0.0.0", a["port"]), reuse_port=False)
print(json.dumps({"listening": a["port"], "openssl": ssl.OPENSSL_VERSION}), flush=True)


def serve(c):
    try:
        with ctx.wrap_socket(c, server_side=True) as t:
            t.recv(1)  # wait for the client to finish and close
    except Exception:
        pass
    finally:
        try: c.close()
        except Exception: pass


while True:
    c, _ = srv.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
