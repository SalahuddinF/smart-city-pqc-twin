#!/usr/bin/env python3
"""
Digital-twin bridge (stdlib only).

Twin (browser)  --POST /command-->  bridge  --GET /desired-->  node agents   (model -> real)
Twin (browser)  <--SSE /events----  bridge  <--POST /report--  node agents   (real  -> model)

The bridge also acts as the city PKI: it issues real certificate chains (ECDSA, RSA, ML-DSA)
with the container's OpenSSL so every node trusts the same root.
"""
import json, os, queue, subprocess, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

PORT = int(os.environ.get("BRIDGE_PORT", "8765"))
HERE = os.path.dirname(os.path.abspath(__file__))
TOPO = json.load(open(os.path.join(HERE, "topology.json")))
PKI_DIR = os.environ.get("PKI_DIR", os.path.join(tempfile.gettempdir(), "twin-pki"))
OFFLINE_AFTER = 6.0  # seconds without heartbeat -> node reported offline to the twin

lock = threading.Lock()
desired = {"seq": 0, "links": {}, "failed": []}
nodes = {}        # id -> last heartbeat dict (+ 'seen')
results = {}      # link id -> last result
subscribers = []  # list of queue.Queue for SSE clients


def broadcast(event, data):
    msg = f"event: {event}\ndata: {json.dumps(data)}\n\n".encode()
    with lock:
        for q in list(subscribers):
            q.put(msg)


def openssl_version():
    try:
        return subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
    except Exception as e:
        return f"unavailable: {e}"


# ------------------------------------------------------------------ PKI
def genkey_args(alg):
    if alg.startswith("EC:"):
        return ["-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{alg[3:]}"]
    if alg.startswith("RSA:"):
        return ["-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{alg[4:]}"]
    return ["-algorithm", alg]  # ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (OpenSSL >= 3.5)


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(" ".join(cmd) + "\n" + r.stderr)
    return r


pki_lock = threading.Lock()


def cli_supports(alg):
    if not alg.startswith("ML-DSA"):
        return True
    r = subprocess.run(["openssl", "list", "-signature-algorithms"], capture_output=True, text=True)
    return alg.lower() in r.stdout.lower()


def issue_with_cryptography(alg, chain, name, d):
    """Fallback for hosts whose openssl CLI predates 3.5 (no ML-DSA). Same files, same profile."""
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import mldsa
    gen = {"ML-DSA-44": mldsa.MLDSA44PrivateKey, "ML-DSA-65": mldsa.MLDSA65PrivateKey,
           "ML-DSA-87": mldsa.MLDSA87PrivateKey}[alg].generate
    now = datetime.datetime.now(datetime.timezone.utc)

    def save(key, cert, kp, cp):
        open(kp, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        open(cp, "wb").write(cert.public_bytes(serialization.Encoding.PEM))

    def load(kp, cp):
        return (serialization.load_pem_private_key(open(kp, "rb").read(), None),
                x509.load_pem_x509_certificate(open(cp, "rb").read()))

    def make(cn, key, issuer_name, issuer_key, ca, pathlen=None, san=None):
        b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
             .issuer_name(issuer_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=pathlen), critical=True)
             .add_extension(x509.KeyUsage(digital_signature=not ca, content_commitment=False, key_encipherment=False,
                                          data_encipherment=False, key_agreement=False, key_cert_sign=ca,
                                          crl_sign=ca, encipher_only=False, decipher_only=False), critical=True))
        if san:
            b = (b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                  .add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False))
        return b.sign(issuer_key, None)

    ca_k, ca_c = os.path.join(d, "root.key"), os.path.join(d, "root.pem")
    if not os.path.exists(ca_c):
        k = gen(); n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"City Root CA ({alg})")])
        save(k, make(n.rfc4514_string()[3:], k, n, k, True), ca_k, ca_c)
    rk, rc = load(ca_k, ca_c)
    int_k, int_c = os.path.join(d, "int.key"), os.path.join(d, "int.pem")
    if not os.path.exists(int_c):
        k = gen(); save(k, make(f"City Issuing CA ({alg})", k, rc.subject, rk, True, 0), int_k, int_c)
    ik, ic = load(int_k, int_c)
    lk, lc = os.path.join(d, f"{name}-c{chain}.key"), os.path.join(d, f"{name}-c{chain}.pem")
    if not os.path.exists(lc):
        sk, sc = (ik, ic) if chain >= 2 else (rk, rc)
        k = gen(); save(k, make(name, k, sc.subject, sk, False, san=name), lk, lc)
    return {"ca": open(ca_c).read(), "chain": open(int_c).read() if chain >= 2 else "",
            "cert": open(lc).read(), "key": open(lk).read()}


def issue(alg, chain, name):
    """Return dict(ca, chain, cert, key) PEM strings. chain = certificates sent by the endpoint (1 or 2)."""
    safe = alg.replace(":", "_")
    d = os.path.join(PKI_DIR, safe)
    os.makedirs(d, exist_ok=True)
    if not cli_supports(alg):
        try:
            with pki_lock:
                return issue_with_cryptography(alg, chain, name, d)
        except ImportError:
            raise RuntimeError(f"{alg} needs OpenSSL 3.5 or newer; this host has {openssl_version()}")
    with pki_lock:
        ca_k, ca_c = os.path.join(d, "root.key"), os.path.join(d, "root.pem")
        if not os.path.exists(ca_c):
            run(["openssl", "genpkey", *genkey_args(alg), "-out", ca_k])
            run(["openssl", "req", "-x509", "-new", "-key", ca_k, "-out", ca_c, "-days", "365",
                 "-subj", f"/CN=City Root CA ({alg})", "-addext", "basicConstraints=critical,CA:TRUE",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
        int_k, int_c = os.path.join(d, "int.key"), os.path.join(d, "int.pem")
        if not os.path.exists(int_c):
            run(["openssl", "genpkey", *genkey_args(alg), "-out", int_k])
            csr = os.path.join(d, "int.csr")
            run(["openssl", "req", "-new", "-key", int_k, "-out", csr, "-subj", f"/CN=City Issuing CA ({alg})"])
            ext = os.path.join(d, "int.ext")
            open(ext, "w").write("[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")
            run(["openssl", "x509", "-req", "-in", csr, "-CA", ca_c, "-CAkey", ca_k, "-CAcreateserial",
                 "-out", int_c, "-days", "365", "-extfile", ext, "-extensions", "v3"])
        lk, lc = os.path.join(d, f"{name}-c{chain}.key"), os.path.join(d, f"{name}-c{chain}.pem")
        if not os.path.exists(lc):
            run(["openssl", "genpkey", *genkey_args(alg), "-out", lk])
            csr = lc + ".csr"
            run(["openssl", "req", "-new", "-key", lk, "-out", csr, "-subj", f"/CN={name}"])
            ext = lc + ".ext"
            open(ext, "w").write(f"[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                 f"extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:{name}\n")
            signer_c, signer_k = (int_c, int_k) if chain >= 2 else (ca_c, ca_k)
            run(["openssl", "x509", "-req", "-in", csr, "-CA", signer_c, "-CAkey", signer_k, "-CAcreateserial",
                 "-out", lc, "-days", "365", "-extfile", ext, "-extensions", "v3"])
        return {"ca": open(ca_c).read(), "chain": open(int_c).read() if chain >= 2 else "",
                "cert": open(lc).read(), "key": open(lk).read()}


# ------------------------------------------------------------------ PKI for IKEv2 (strongSwan `pki`)
# alg examples: ecdsa:p384, ecdsa:p256, rsa:2048, mldsa65, mldsa65+ecdsa384 (RFC 10073 composite)
def pki_gen_args(alg):
    if alg.startswith("ecdsa:"):
        return ["--type", "ecdsa", "--curve", alg.split(":")[1]]
    if alg.startswith("rsa:"):
        return ["--type", "rsa", "--size", alg.split(":")[1]]
    return ["--type", alg]


def sw_run(args, out):
    r = subprocess.run(["pki", *args, "--outform", "der"], capture_output=True)
    if r.returncode != 0 or not r.stdout:
        raise RuntimeError("pki " + " ".join(args[:2]) + ": " + (r.stderr.decode(errors="replace").strip() or "failed"))
    open(out, "wb").write(r.stdout)


def b64(path):
    import base64
    return base64.b64encode(open(path, "rb").read()).decode()


def issue_sw(alg, name, cert_only=False):
    """IKEv2 peers send their leaf certificate only. Normal path: root CA -> leaf (DER, as in strongSwan's tests).
    If pki cannot load the CA key to sign (seen with RFC 10073 composite keys in pki 6.2.0), every peer gets a
    self-signed leaf of the same algorithm and the other side pins (trusts) that exact certificate."""
    d = os.path.join(PKI_DIR, "sw", alg.replace(":", "_").replace("+", "_"))
    os.makedirs(d, exist_ok=True)
    with pki_lock:
        mode_f = os.path.join(d, "mode")
        mode = open(mode_f).read().strip() if os.path.exists(mode_f) else ""
        ck, cc = os.path.join(d, "ca.der"), os.path.join(d, "ca.crt")
        lk, lc = os.path.join(d, f"{name}.key"), os.path.join(d, f"{name}.crt")
        if mode != "pinned":
            try:
                if not os.path.exists(cc):
                    sw_run(["--gen", *pki_gen_args(alg)], ck)
                    sw_run(["--self", "--ca", "--lifetime", "3650", "--in", ck, "--dn", f"O=PQC Twin, CN=City VPN CA ({alg})"], cc)
                if not os.path.exists(lc):
                    if not os.path.exists(lk):
                        sw_run(["--gen", *pki_gen_args(alg)], lk)
                    sw_run(["--issue", "--cacert", cc, "--cakey", ck, "--in", lk, "--type", "priv", "--lifetime", "365",
                            "--dn", f"O=PQC Twin, CN={name}", "--san", name, "--flag", "serverAuth", "--flag", "clientAuth"], lc)
                open(mode_f, "w").write("ca")
                out = {"trust": "ca", "ca": b64(cc), "cert": b64(lc)}
                if not cert_only:
                    out["key"] = b64(lk)
                return out
            except RuntimeError as e:
                if "CA private key" not in str(e) and "issue" not in str(e):
                    raise
                open(mode_f, "w").write("pinned")
                for f in os.listdir(d):
                    if f.endswith(".crt"):
                        os.remove(os.path.join(d, f))
        if not os.path.exists(lc):
            if not os.path.exists(lk):
                sw_run(["--gen", *pki_gen_args(alg)], lk)
            sw_run(["--self", "--lifetime", "365", "--in", lk, "--dn", f"O=PQC Twin, CN={name}", "--san", name,
                    "--flag", "serverAuth", "--flag", "clientAuth"], lc)
        out = {"trust": "pinned", "cert": b64(lc)}
        if not cert_only:
            out["key"] = b64(lk)
        return out


# ------------------------------------------------------------------ HTTP
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Private-Network", "true")

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self._cors()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/events":
            self.send_response(200)
            self._cors()
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            mq = queue.Queue()
            with lock:
                subscribers.append(mq)
            try:
                self.wfile.write(f"event: hello\ndata: {json.dumps(snapshot())}\n\n".encode())
                self.wfile.flush()
                while True:
                    try:
                        msg = mq.get(timeout=15)
                    except queue.Empty:
                        msg = b": keep-alive\n\n"
                    self.wfile.write(msg)
                    self.wfile.flush()
            except Exception:
                pass
            finally:
                with lock:
                    if mq in subscribers:
                        subscribers.remove(mq)
            return
        if u.path == "/desired":
            node = q.get("node", "")
            with lock:
                out = {"seq": desired["seq"], "down": node in desired["failed"], "links": []}
                for l in TOPO["links"]:
                    if node not in (l["server"], l["client"]):
                        continue
                    cfg = desired["links"].get(l["id"])
                    if not cfg:
                        continue
                    peer = l["client"] if node == l["server"] else l["server"]
                    out["links"].append({**cfg, "id": l["id"], "port": l["port"], "proto": l.get("proto", "tls"),
                                         "role": "server" if node == l["server"] else "client",
                                         "peer": peer, "peer_down": peer in desired["failed"]})
            return self._json(out)
        if u.path == "/pki":
            try:
                return self._json(issue(q["alg"], int(q.get("chain", "1")), q["name"]))
            except Exception as e:
                return self._json({"error": str(e)}, 500)
        if u.path == "/pki-sw":
            try:
                return self._json(issue_sw(q["alg"], q["name"], q.get("certonly") == "1"))
            except Exception as e:
                return self._json({"error": str(e)}, 500)
        if u.path == "/status":
            return self._json(snapshot())
        if u.path in ("/", "/health"):
            return self._json({"ok": True, "bridge": "pqc-twin", "openssl": openssl_version()})
        self._json({"error": "not found"}, 404)

    def do_POST(self):
        u = urlparse(self.path)
        data = self._body()
        if u.path == "/command":  # model -> real
            with lock:
                desired["seq"] += 1
                desired["links"] = data.get("links", {})
                desired["failed"] = data.get("failed", [])
                seq = desired["seq"]
            broadcast("command", {"seq": seq, "failed": desired["failed"], "links": list(desired["links"].keys())})
            return self._json({"ok": True, "seq": seq})
        if u.path == "/report":  # real -> model
            kind = data.get("type")
            if kind == "heartbeat":
                with lock:
                    nodes[data["node"]] = {**data, "seen": time.time()}
            elif kind == "result":
                with lock:
                    results[data["link"]] = data
                broadcast("result", data)
            return self._json({"ok": True})
        self._json({"error": "not found"}, 404)


def snapshot():
    now = time.time()
    with lock:
        ns = {k: {**{kk: vv for kk, vv in v.items() if kk != "seen"}, "online": now - v["seen"] < OFFLINE_AFTER,
                  "age_s": round(now - v["seen"], 1)} for k, v in nodes.items()}
        return {"seq": desired["seq"], "nodes": ns, "results": results, "topology": TOPO["links"],
                "bridge_openssl": openssl_version()}


def status_loop():
    while True:
        time.sleep(2)
        broadcast("status", snapshot())


if __name__ == "__main__":
    os.makedirs(PKI_DIR, exist_ok=True)
    threading.Thread(target=status_loop, daemon=True).start()
    print(f"[bridge] listening on :{PORT} · {openssl_version()} · PKI in {PKI_DIR}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
