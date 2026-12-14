#!/usr/bin/env python3
"""
Node agent — runs inside one container = one physical twin node.

* Pulls its desired configuration from the bridge (model -> real).
* Servers run a real TLS 1.3 server (srv_worker.py, OpenSSL 3.5 via Python ssl) with the requested
  key-exchange group and certificate chain.
* Clients run real TLS 1.3 handshakes (hs_worker.py): exact bytes on the wire, TCP+TLS time and peak RAM,
  and push every result to the bridge (real -> model).
* Clients shape their own egress with Linux netem so the link has the RTT / loss / rate of the twin's medium.
"""
import json, os, platform, signal, socket, subprocess, tempfile, threading, time, urllib.error, urllib.request
from ike import Ike

NODE = os.environ["NODE_ID"]
BRIDGE = os.environ.get("BRIDGE_URL", "http://bridge:8765")
HOST_OF = json.loads(os.environ.get("HOST_MAP", "{}"))  # optional override: {"EDG-3":"127.0.0.1"}
IFACE = os.environ.get("NETEM_IFACE", "eth0")
INTERVAL = float(os.environ.get("HANDSHAKE_INTERVAL", "3"))
WORK = tempfile.mkdtemp(prefix=f"agent-{NODE}-")

servers = {}   # link id -> (Popen, cfg_key)
netem_state = {"ok": None, "applied": None, "error": ""}


def http(path, data=None):
    req = urllib.request.Request(BRIDGE + path, data=json.dumps(data).encode() if data is not None else None,
                                 headers={"Content-Type": "application/json"}, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read() or b"{}")


def host(node):
    return HOST_OF.get(node, node.lower())


def cpu_model():
    try:
        for line in open("/proc/cpuinfo"):
            if line.lower().startswith(("model name", "hardware", "cpu model")):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return platform.processor() or platform.machine()


OPENSSL = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
CPU = cpu_model()


def pki(alg, chain, name):
    d = os.path.join(WORK, alg.replace(":", "_") + f"-c{chain}")
    files = {k: os.path.join(d, k + ".pem") for k in ("ca", "chain", "cert", "key")}
    if not os.path.exists(files["cert"]):
        os.makedirs(d, exist_ok=True)
        b = http(f"/pki?alg={urllib.request.quote(alg)}&chain={chain}&name={name}")
        if "error" in b:
            raise RuntimeError(f"PKI could not issue {alg} certificates with this OpenSSL: " + b["error"].strip().splitlines()[-1][:160])
        for k, p in files.items():
            open(p, "w").write(b[k])
    return files


# ------------------------------------------------------------------ netem (client side)
def tc(*args):
    return subprocess.run(["tc", *args], capture_output=True, text=True)


def apply_netem(per_peer):
    """per_peer: {peer_ip: {delay, loss, rate_kbit}}. Each client link gets its own netem, matched on the
    peer's IP, so a router with several VPN links shapes each one separately. Other traffic is untouched."""
    key = json.dumps(per_peer, sort_keys=True)
    if netem_state["applied"] == key:
        return
    try:
        tc("qdisc", "del", "dev", IFACE, "root")
    except FileNotFoundError:
        netem_state.update(ok=False, applied=key, error="tc (iproute2) not installed — link shaping off")
        return
    shaped = {ip: n for ip, n in per_peer.items() if n.get("delay", 0) > 0 or n.get("loss", 0) > 0 or n.get("rate_kbit")}
    if not shaped:
        netem_state.update(ok=True, applied=key, error="")
        return
    errs = []
    r = tc("qdisc", "add", "dev", IFACE, "root", "handle", "1:", "htb", "default", "99")
    if r.returncode == 0:
        tc("class", "add", "dev", IFACE, "parent", "1:", "classid", "1:99", "htb", "rate", "10gbit")
        for i, (ip, n) in enumerate(sorted(shaped.items())):
            cid = 10 + i
            tc("class", "add", "dev", IFACE, "parent", "1:", "classid", f"1:{cid}", "htb", "rate", "10gbit")
            ne = ["qdisc", "add", "dev", IFACE, "parent", f"1:{cid}", "handle", f"{cid}:", "netem"]
            if n.get("delay", 0) > 0: ne += ["delay", f"{n['delay']:.3f}ms"]
            if n.get("loss", 0) > 0: ne += ["loss", f"{n['loss']}%"]
            if n.get("rate_kbit"): ne += ["rate", f"{int(n['rate_kbit'])}kbit"]
            r1 = tc(*ne)
            r2 = tc("filter", "add", "dev", IFACE, "parent", "1:", "protocol", "ip", "prio", "1", "u32",
                    "match", "ip", "dst", f"{ip}/32", "flowid", f"1:{cid}")
            for rr in (r1, r2):
                if rr.returncode != 0:
                    errs.append(rr.stderr.strip())
    else:
        # kernel without htb/u32: one netem for all traffic (first link's values)
        tc("qdisc", "del", "dev", IFACE, "root")
        n = next(iter(shaped.values()))
        ne = ["qdisc", "replace", "dev", IFACE, "root", "netem"]
        if n.get("delay", 0) > 0: ne += ["delay", f"{n['delay']:.3f}ms"]
        if n.get("loss", 0) > 0: ne += ["loss", f"{n['loss']}%"]
        if n.get("rate_kbit"): ne += ["rate", f"{int(n['rate_kbit'])}kbit"]
        r = tc(*ne)
        errs.append("no per-link shaping (htb missing); one netem for all links" if r.returncode == 0 else (r.stderr.strip() or "tc failed"))
    ok = not errs or errs[0].startswith("no per-link")
    netem_state.update(ok=ok, applied=key, error="; ".join(e for e in errs if e)[:200])


WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hs_worker.py")
SRV_WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "srv_worker.py")


def group_conf(group):
    p = os.path.join(WORK, f"groups-{group}.cnf")
    if not os.path.exists(p):
        open(p, "w").write("openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\n"
                           f"system_default = sys_def\n[sys_def]\nGroups = {group}\n")
    return p


# ------------------------------------------------------------------ server role
def ensure_server(l):
    key = json.dumps({k: l[k] for k in ("group", "sig", "chain", "mutual")}, sort_keys=True)
    cur = servers.get(l["id"])
    if cur and cur[1] == key and cur[0].poll() is None:
        return
    stop_server(l["id"])
    f = pki(l["sig"], l["chain"], host(NODE))
    certfile = f["cert"]
    if l["chain"] >= 2:
        certfile = f["cert"] + ".full"
        if not os.path.exists(certfile):
            open(certfile, "w").write(open(f["cert"]).read() + open(f["chain"]).read())
    arg = {"port": l["port"], "certfile": certfile, "key": f["key"], "ca": f["ca"], "mutual": l["mutual"]}
    env = {**os.environ, "OPENSSL_CONF": group_conf(l["group"])}
    p = subprocess.Popen(["python3", SRV_WORKER, json.dumps(arg)], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    servers[l["id"]] = (p, key)
    time.sleep(0.3)


def stop_server(lid):
    cur = servers.pop(lid, None)
    if cur and cur[0].poll() is None:
        cur[0].send_signal(signal.SIGTERM)
        try:
            cur[0].wait(2)
        except Exception:
            cur[0].kill()


# ------------------------------------------------------------------ client role
def handshake(l):
    f = pki(l["sig"], l["chain"], host(NODE))
    certfile = f["cert"]
    if l["mutual"] and l["chain"] >= 2:
        certfile = f["cert"] + ".full"
        if not os.path.exists(certfile):
            open(certfile, "w").write(open(f["cert"]).read() + open(f["chain"]).read())
    arg = {"host": host(l["peer"]), "port": l["port"], "sni": host(l["peer"]), "ca": f["ca"],
           "mutual": l["mutual"], "certfile": certfile, "key": f["key"]}
    env = {**os.environ, "OPENSSL_CONF": group_conf(l["group"])}
    p = subprocess.Popen(["python3", WORKER, json.dumps(arg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    out = p.stdout.read()
    err = p.stderr.read()
    _, status, ru = os.wait4(p.pid, 0)
    p.returncode = os.waitstatus_to_exitcode(status)
    try:
        r = json.loads(out.strip().splitlines()[-1])
    except Exception:
        r = {"ok": False, "error": (err or out or "worker failed").strip()[-300:]}
    r["maxrss_kb"] = ru.ru_maxrss
    return r


# ------------------------------------------------------------------ main loop
IKE_INTERVAL = float(os.environ.get("IKE_INTERVAL", "5"))
ike = Ike(NODE, http, host)


def report(l, d, r):
    http("/report", {"type": "result", "node": NODE, "link": l["id"], "proto": l.get("proto", "tls"), "seq": d["seq"],
                     "mode": l.get("mode"), "strength": l.get("strength"), "group": l["group"], "sig": l["sig"],
                     "chain": l.get("chain"), "mutual": l.get("mutual"), "netem": l.get("netem"), "netem_ok": netem_state["ok"],
                     "openssl": OPENSSL, "cpu": CPU, "ts": time.time(), **r})


def ike_job(l, d):
    try:
        r = ike.measure(l)
    except Exception as e:
        r = {"ok": False, "error": str(e)[:300]}
    try:
        report(l, d, {**r, "openssl": r.get("openssl") or ike.ver})
    except Exception:
        pass
    ike.done(l["id"])


def main():
    print(f"[{NODE}] agent up · {OPENSSL} · {CPU} · {ike.ver or 'no strongSwan'} · bridge {BRIDGE}", flush=True)
    last_run = {}
    while True:
        try:
            d = http(f"/desired?node={NODE}")
        except Exception as e:
            print(f"[{NODE}] bridge unreachable: {e}", flush=True)
            time.sleep(2)
            continue
        down = d.get("down", False)
        tls = [l for l in d["links"] if l.get("proto", "tls") == "tls"]
        ikes = [l for l in d["links"] if l.get("proto") == "ike"]
        active = {l["id"] for l in tls}
        for lid in list(servers):
            if down or lid not in active:
                stop_server(lid)
        # model -> real: shaping for every link this node starts (per peer IP)
        per_peer = {}
        for l in d["links"]:
            if l["role"] == "client" and not down:
                try:
                    per_peer[socket.gethostbyname(host(l["peer"]))] = l.get("netem", {})
                except OSError:
                    pass
        apply_netem(per_peer)
        if ikes:
            try:
                ike.configure(ikes, down)
            except Exception as e:
                ike.cfg_err = {l["id"]: f"VPN daemon error: {e}" for l in ikes}
        roles = []
        for l in d["links"]:
            roles.append(f"{l['role']}:{l['id']}")
            if down or not l.get("supported", True):
                continue
            if l.get("proto") == "ike":
                if l["role"] == "client" and not l.get("peer_down") and ike.due(l["id"], IKE_INTERVAL):
                    threading.Thread(target=ike_job, args=(l, d), daemon=True).start()
                continue
            try:
                if l["role"] == "server":
                    ensure_server(l)
                else:
                    if l.get("peer_down"):
                        continue
                    if time.time() - last_run.get(l["id"], 0) >= INTERVAL:
                        last_run[l["id"]] = time.time()
                        report(l, d, handshake(l))
            except Exception as e:
                http("/report", {"type": "result", "node": NODE, "link": l["id"], "proto": "tls", "seq": d["seq"], "ok": False,
                                 "error": str(e)[:300], "group": l.get("group"), "sig": l.get("sig"), "ts": time.time(), "openssl": OPENSSL})
        try:
            http("/report", {"type": "heartbeat", "node": NODE, "state": "down (set by twin)" if down else "running",
                             "roles": roles, "openssl": OPENSSL, "cpu": CPU, "netem": netem_state, "strongswan": ike.ver,
                             "ike_errors": ike.cfg_err})
        except Exception:
            pass
        time.sleep(1)


if __name__ == "__main__":
    main()
