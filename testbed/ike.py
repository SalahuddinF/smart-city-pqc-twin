"""
Real IKEv2 (router VPN) handshakes for the twin, using strongSwan 6.2 (charon + swanctl).

* One charon daemon per container; every IKE link of this node is one swanctl connection.
* Certificates come from the bridge (/pki-sw), made with strongSwan's own `pki` tool, so ECDSA, RSA,
  ML-DSA (FIPS 204) and RFC 10073 composite ML-DSA keys all work the same way.
* The initiator measures each handshake from charon's log (ms timestamps, one tag per IKE_SA):
  bytes per exchange and direction, number of packets/fragments, time from "initiating" to "established".
"""
import base64, json, os, re, shutil, socket, subprocess, threading, time, urllib.parse

CHARON = next((p for p in ("/usr/libexec/ipsec/charon", "/usr/lib/ipsec/charon", "/usr/sbin/charon") if os.path.exists(p)), None)
LOG = "/var/log/charon-twin.log"
SW = "/etc/swanctl"
VICI = ("/var/run/charon.vici", "/run/charon.vici")

STRONGSWAN_CONF = f"""# written by the PQC twin agent
charon {{
  load_modular = yes
  plugins {{
    include strongswan.d/charon/*.conf
  }}
  # ML-DSA certificates + signatures make IKE_AUTH far larger than the 10000-byte default
  max_packet = 65000
  # one log line per packet, with ms timestamps and the IKE_SA tag <conn|id>
  filelog {{
    twin {{
      path = {LOG}
      time_format = %s
      time_add_ms = yes
      ike_name = yes
      append = yes
      flush_line = yes
      default = 1
    }}
  }}
  syslog {{
    daemon {{
      default = -1
    }}
  }}
}}
include strongswan.d/*.conf
"""

SEND = re.compile(r"sending packet: .*\((\d+) bytes\)")
RECV = re.compile(r"received packet: .*\((\d+) bytes\)")
GEN = re.compile(r"generating (\S+) (?:request|response) \d+ \[(.*)\]")
PARSED = re.compile(r"parsed (\S+) (?:request|response) \d+")
ERRS = re.compile(r"(AUTHENTICATION_FAILED|NO_PROPOSAL_CHOSEN|INVALID_KE_PAYLOAD|no trusted|failed|unable to|giving up|"
                  r"not supported|no private key|constraint check)", re.I)


def version():
    try:
        r = subprocess.run(["swanctl", "--version"], capture_output=True, text=True, timeout=5)
        m = re.search(r"(\d+\.\d+\.\d+\S*)", r.stdout + r.stderr)
        return "strongSwan " + (m.group(1) if m else "?")
    except Exception:
        return ""


class Ike:
    def __init__(self, node, http, host):
        self.node, self.http, self.host = node, http, host
        self.proc = None
        self.key = None
        self.cfg_err = {}          # link id -> error while configuring
        self.trust = {}            # link id -> 'ca' or 'pinned'
        self.busy = set()
        self.last = {}
        self.lock = threading.Lock()
        self.ver = version() if CHARON else ""

    # ---------------------------------------------------------------- daemon
    def available(self):
        return bool(CHARON) and shutil.which("swanctl") is not None

    def start(self):
        if self.proc and self.proc.poll() is None:
            return
        open("/etc/strongswan.conf", "w").write(STRONGSWAN_CONF)
        open(LOG, "a").close()
        self.proc = subprocess.Popen([CHARON], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if any(os.path.exists(v) for v in VICI):
                return
            time.sleep(0.1)
        raise RuntimeError("charon did not start (no vici socket)")

    def swanctl(self, *args, timeout=30):
        return subprocess.run(["swanctl", *args], capture_output=True, text=True, timeout=timeout)

    # ---------------------------------------------------------------- config (model -> real)
    def configure(self, links, down):
        """links: this node's IKE links from /desired (both roles)."""
        if not self.available():
            self.cfg_err = {l["id"]: "strongSwan is not installed in this image — rebuild with docker compose up --build" for l in links}
            return
        key = json.dumps({"down": down, "links": sorted(({k: l.get(k) for k in ("id", "group", "sig", "peer", "role", "supported")}
                                                          for l in links), key=lambda x: x["id"])}, sort_keys=True)
        if key == self.key and self.proc and self.proc.poll() is None:
            return
        self.start()
        for sub in ("x509", "x509ca", "private"):
            d = os.path.join(SW, sub)
            os.makedirs(d, exist_ok=True)
            for f in os.listdir(d):
                os.remove(os.path.join(d, f))
        me = self.host(self.node)
        conns, errs = [], {}
        for l in ([] if down else links):
            if not l.get("supported", True):
                continue
            try:
                p = self.http("/pki-sw?" + urllib.parse.urlencode({"alg": l["sig"], "name": me}))
                if "error" in p:
                    raise RuntimeError(p["error"].strip().splitlines()[-1][:200])
                safe = re.sub(r"[^A-Za-z0-9]", "_", l["sig"])
                open(os.path.join(SW, "x509", f"{l['id']}.der"), "wb").write(base64.b64decode(p["cert"]))
                open(os.path.join(SW, "private", f"{l['id']}.der"), "wb").write(base64.b64decode(p["key"]))
                remote_certs = ""
                if p.get("trust") == "pinned":
                    q = self.http("/pki-sw?" + urllib.parse.urlencode({"alg": l["sig"], "name": self.host(l["peer"]), "certonly": "1"}))
                    if "error" in q:
                        raise RuntimeError(q["error"].strip().splitlines()[-1][:200])
                    open(os.path.join(SW, "x509", f"{l['id']}-peer.der"), "wb").write(base64.b64decode(q["cert"]))
                    remote_certs = f"\n      certs = {l['id']}-peer.der"
                else:
                    open(os.path.join(SW, "x509ca", f"{safe}.der"), "wb").write(base64.b64decode(p["ca"]))
                self.trust[l["id"]] = p.get("trust", "ca")
                peer_ip = socket.gethostbyname(self.host(l["peer"]))
                conns.append(f"""  {l['id']} {{
    version = 2
    local_addrs = %any
    remote_addrs = {peer_ip}
    proposals = {l['group']}
    fragmentation = yes
    # always put the certificate in IKE_AUTH (as the twin's model does), even if the peer sent no CERTREQ
    send_cert = always
    mobike = no
    unique = never
    rekey_time = 0
    reauth_time = 0
    dpd_delay = 0
    local {{
      auth = pubkey
      certs = {l['id']}.der
      id = {me}
    }}
    remote {{
      auth = pubkey
      id = {self.host(l['peer'])}{remote_certs}
    }}
    children {{
      {l['id']} {{
        local_ts = dynamic
        remote_ts = dynamic
        esp_proposals = aes256gcm16
        start_action = none
        rekey_time = 0
      }}
    }}
  }}""")
            except Exception as e:
                errs[l["id"]] = f"VPN setup failed for {l['sig']}: {e}"
        open(os.path.join(SW, "swanctl.conf"), "w").write("connections {\n" + "\n".join(conns) + "\n}\n")
        r1 = self.swanctl("--load-creds", "--clear", "--noprompt")
        r2 = self.swanctl("--load-conns")
        if r2.returncode != 0:
            lines = (r2.stdout + r2.stderr).strip().splitlines()
            msg = [x for x in lines if "fail" in x.lower() or "invalid" in x.lower() or "unknown" in x.lower()][:1] or lines
            for l in links:
                errs.setdefault(l["id"], "swanctl --load-conns: " + (" | ".join(msg[:1] + lines[-1:]) if msg else "failed"))
        if r1.returncode != 0:
            msg = (r1.stdout + r1.stderr).strip().splitlines()
            for l in links:
                errs.setdefault(l["id"], "swanctl --load-creds: " + (msg[-1] if msg else "failed"))
        self.cfg_err = errs
        self.key = key

    # ---------------------------------------------------------------- measurement (real -> model)
    def due(self, lid, interval):
        with self.lock:
            if lid in self.busy or time.time() - self.last.get(lid, 0) < interval:
                return False
            self.busy.add(lid)
            self.last[lid] = time.time()
            return True

    def done(self, lid):
        with self.lock:
            self.busy.discard(lid)

    def measure(self, l):
        lid = l["id"]
        if lid in self.cfg_err:
            return {"ok": False, "error": self.cfg_err[lid]}
        try:
            if os.path.getsize(LOG) > 30_000_000:
                open(LOG, "w").close()
        except OSError:
            pass
        t_call = time.perf_counter()
        r = self.swanctl("--initiate", "--child", lid, "--ike", lid, "--timeout", "45", timeout=60)
        wall_ms = round((time.perf_counter() - t_call) * 1000, 3)
        out = r.stdout + r.stderr
        m = re.search(r"initiating IKE_SA (\S+)\[(\d+)\]", out)
        if not m:
            tail = [x for x in out.strip().splitlines() if x.strip()][-2:]
            return {"ok": False, "error": " | ".join(tail)[:300] or "swanctl --initiate failed"}
        uid = m.group(2)
        time.sleep(0.4)  # let charon flush the last lines
        res = self.parse(lid, uid, out, wall_ms)
        res["openssl"] = self.ver
        res["trust"] = self.trust.get(lid, "ca")
        self.swanctl("--terminate", "--ike-id", uid, "--force", "--timeout", "5", timeout=15)
        if not res["ok"] and not res.get("error"):
            errs = [x for x in out.splitlines() if ERRS.search(x)]
            res["error"] = (errs[-1].strip() if errs else (out.strip().splitlines() or ["failed"])[-1])[:300]
        return res

    def parse(self, lid, uid, out="", wall_ms=None):
        tag = f"<{lid}|{uid}>"
        entries = []
        try:
            with open(LOG, errors="replace") as f:
                for line in f:
                    if tag in line:
                        try:
                            entries.append((float(line.split(None, 1)[0]), line.split(tag, 1)[1].strip()))
                        except ValueError:
                            pass
        except OSError:
            pass
        timing = "charon log"
        if not any("established" in m for _, m in entries):
            # fallback: swanctl's own output (same messages, no timestamps) + wall-clock time
            entries = [(None, re.sub(r"^\[\w+\]\s*", "", x.strip())) for x in out.splitlines() if x.strip().startswith("[")]
            timing = "wall clock (swanctl)"
        return parse_entries(entries, wall_ms, timing)


def parse_entries(entries, wall_ms=None, timing="charon log"):
    t0 = t_est = None
    cur = None
    pending = 0
    ex = {}            # exchange -> [initiator sent, initiator received]
    sent = recv = pk = frag = 0
    child = False
    err = ""
    for ts, msg in entries:
        if t0 is None:
            t0 = ts
        if t_est is None:
            g = GEN.search(msg)
            if g:
                cur = g.group(1)
                if "EF(" in g.group(2):
                    frag += 1
            s = SEND.search(msg)
            if s:
                n = int(s.group(1)); sent += n; pk += 1
                ex.setdefault(cur or "?", [0, 0])[0] += n
            rv = RECV.search(msg)
            if rv:
                n = int(rv.group(1)); recv += n; pk += 1; pending += n
            pa = PARSED.search(msg)
            if pa:
                ex.setdefault(pa.group(1), [0, 0])[1] += pending
                pending = 0
            if re.search(r"IKE_SA \S+\[\d+\] established", msg):
                t_est = ts if ts is not None else -1
                continue
            if ERRS.search(msg) and not err:
                err = msg
        if re.search(r"CHILD_SA \S+\{\d+\} established", msg):
            child = True
    if t_est is None:
        return {"ok": False, "error": err[:300] if err else "IKE_SA not established"}
    ms = round((t_est - t0) * 1000, 3) if (t0 is not None and t_est != -1) else wall_ms
    return {"ok": True, "ms": ms, "bytes": sent + recv, "bytes_c": sent, "bytes_s": recv, "packets": pk,
            "fragments": frag, "exchanges": ex, "child": child, "timing": timing}
