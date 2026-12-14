# Smart-City PQC Digital Twin: model ↔ real testbed

This repository holds both halves of the twin, plus the measured results:

| Part | What it is |
|---|---|
| `smart-city-pqc-digital-twin.html` | **The model.** 24 devices and 26 links. Every value is sourced and tagged Measured / Standard / Derived / Proxy / Input. Open it in Chrome or Edge. |
| `results/` | **Measured data.** 2,218 real handshakes (`pqc-twin-all-handshakes.csv`), the per-stage summary (`pqc-twin-results-summary.csv`) and the figure (`pqc-twin-handshake-sizes.png` / `.pdf`). |
| `testbed/` | **The real side.** 16 Docker containers and a small bridge that connects them to the model. They run real TLS 1.3 handshakes with OpenSSL 3.5 on 7 links and real router VPN handshakes (IKEv2) with strongSwan 6.2 on 11 links, using ML-KEM (FIPS 203), ML-DSA (FIPS 204) and composite certificates (RFC 10073). |

With both running you have a two-way twin (Kritzinger et al. 2018):

- **Model → real.** Change the stage (1–4), algorithm strength or packet loss, or fail a device in the HTML. Within about a second the containers switch key-exchange group and certificates, re-shape the link with `tc netem`, or go down.
- **Real → model.** Each container reports heartbeats and every handshake it measures. A container you stop turns red on the map, and it recovers when you start it again. Measured bytes and times appear next to the model's predictions, and you can export them for the paper.

## Results

![Handshake size per migration stage, measured vs model](results/pqc-twin-handshake-sizes.png)

Median handshake size (both directions), measured on the testbed:

| Stage | TLS 1.3 (mutual auth) | IKEv2 VPN |
|---|---|---|
| ① Today (ECDH + ECDSA) | 2.5 KB | 2.2 KB |
| ② Hybrid key exchange (+ ML-KEM-768) | 4.8 KB | 4.7 KB |
| ③ Hybrid + composite certificates (RFC 10073) | model only (31.9 KB) | 22.5 KB |
| ④ Fully PQC (ML-KEM-768 + ML-DSA-65) | 31.7 KB | 21.7 KB |
| ④ CNSA 2.0 (ML-KEM-1024 + ML-DSA-87) | 43.0 KB | 29.5 KB |

Model error on post-quantum stages is −1 to −2.5% for TLS and −4 to −5% for the VPN. The VPN gap comes from per-fragment headers: IKE_AUTH splits into 8–11 RFC 7383 fragments. Full table: `results/pqc-twin-results-summary.csv`.

## Run it on Windows

**Requirements:** Windows 10/11 (64-bit), 8 GB RAM or more, hardware virtualization enabled in BIOS/UEFI (check Task Manager → Performance → CPU → "Virtualization: Enabled"), and an internet connection for the first build.

1. Clone or download this repository.
2. Install or update **WSL 2**: open PowerShell **as Administrator** (right-click Start → Terminal (Admin)) and run:
   ```
   wsl --install
   ```
   If WSL is already installed, run `wsl --update` instead. Restart the PC if asked.
3. Install **Docker Desktop** (https://www.docker.com/products/docker-desktop/), keep the default WSL 2 backend, then start it. Wait until it shows "Engine running".
4. Open **PowerShell** in the `testbed` folder (in Explorer: right-click inside the folder → "Open in Terminal" on Windows 11, or Shift + right-click → "Open PowerShell window here" on Windows 10) and run:
   ```
   docker compose up --build
   ```
   The first build downloads Debian 13 and compiles strongSwan 6.2 from source, so it takes about 5–10 minutes. Leave this window open. Later starts only need `docker compose up`.
5. Open `smart-city-pqc-digital-twin.html` in **Chrome or Edge** and click **○ Connect real testbed** (top right). The button should read **● Live: 16/16 devices**. (Brave's Shields can block the page from reaching the testbed on `localhost`.)
6. Pick stage **④ Fully post-quantum** and open the **Live** tab. After a few seconds each link shows *Model N B · Real N B · model ±x%*.

On **macOS or Linux** skip step 2: install Docker Desktop (Mac) or Docker Engine with the Compose plugin (Linux), then follow steps 4–6.

To stop everything, press Ctrl + C in PowerShell, then run `docker compose down`.

### Things to try

| Action | Command / click | What you should see |
|---|---|---|
| Real outage → model | `docker compose stop iot-06` | SOS Beacon turns **FAILED** on the map after about 6 s. `docker compose start iot-06` brings it back. |
| Router outage → model | `docker compose stop rtr-1` | Core Router-01 fails in the twin, which shows which edges reroute through Core Router-02. |
| Model outage → real | Click a device → fail it, or "⚡ Fail Core Router-01" | `docker compose logs edg-3` shows "down (set by twin)", and its server stops. |
| Bad network | Move the *packet loss* slider | Clients apply the loss with netem; real handshake times go up. |
| Collect data | Live tab → **⬇ Live log** | CSV with one row per real handshake, logged next to the model's prediction. |
| Validation table | Live tab → **➕ Add current results** | Results appear in Research → "Validate against your own measurements". |

## What is real and what is not (for the methods section)

- **Real:** the TLS 1.3 handshakes (OpenSSL 3.5 in Debian 13), key-exchange groups (X25519, P-256, P-384, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024), the X.509 chains (root → issuing CA → leaf; ECDSA, RSA or ML-DSA-44/65/87), mutual authentication where the twin's link uses it, and the exact byte counts on the wire.
- **Emulated:** link delay, loss and rate, via Linux netem on each client's egress using the twin's medium values. Wi-Fi links get no added delay, because the published Wi-Fi measurements already include it.
- **Not the field hardware:** every container runs on your PC's CPU. Real **time** is therefore "PC crypto + emulated network". It is not an ESP32 or Cortex-M4; for those devices the model uses published measurements (pqm4, Tasopoulos et al., Gillot et al.). Compare **bytes** one to one, and use real **time** to check the network part of the model.
- **Real (VPN links):** IKEv2 handshakes between router, cloud and edge containers with strongSwan 6.2: the classical key exchange (ECDH P-384/P-256) or ML-KEM in IKE_SA_INIT, the extra ML-KEM exchange in IKE_INTERMEDIATE (RFC 9370), IKE fragmentation (RFC 7383), and ECDSA, RSA, ML-DSA or composite certificates. Bytes come from strongSwan's own packet log (UDP payload, every fragment). Time runs from "initiating IKE_SA" to "IKE_SA established". Each side sends its leaf certificate only.
- **Stage ③ on TLS links** runs in the model only, because OpenSSL 3.5 can't make composite certificates. Stage ③ on **VPN links runs for real**, because strongSwan 6.2 supports RFC 10073.
- **Not mirrored in containers:** the DTLS, LoRaWAN, V2X and City PKI links, which stay model-only.

### TLS pre-check (same code, OpenSSL 3.5 library, agents on one Linux host, before the Windows Docker run)

The VPN links were first measured on the Windows testbed run; see Results above.

| Configuration (mutual, chain of 2) | Model | Real | Model error |
|---|---|---|---|
| X25519 + ECDSA P-256 (stage ①) | 2,005 B | 2,701 B | −25.8% (inside model range 1,877–3,863 B) |
| X25519MLKEM768 + ECDSA P-256 (stage ②) | 4,277 B | 4,965 B | −13.9% (inside range 4,149–6,135 B) |
| ML-KEM-768 + ML-DSA-44 (stage ④) | 23,289 B | 23,727 B | −1.8% |
| ML-KEM-768 + ML-DSA-65 (stage ④) | 31,183 B | 31,621 B | −1.4% |
| ML-KEM-1024 + ML-DSA-87 (stage ④, CNSA 2.0) | 42,559 B | 42,953 B | −0.9% |

On classical links the per-certificate overhead (names, extensions) is a large share of the handshake, so the model's central value is further off there. It is still inside the range the model reports. Rerun these on your machine and report your own numbers.

## Troubleshooting

- **Docker Desktop says WSL is missing or outdated**: run `wsl --install` (or `wsl --update`) in an administrator PowerShell, restart, and start Docker Desktop again.
- **Docker Desktop says virtualization is disabled**: turn on Intel VT-x / AMD SVM in the BIOS/UEFI settings.
- **"No bridge at http://localhost:8765"**: Docker is not running yet, `docker compose up` is still building, or the browser is blocking `localhost` (use Chrome or Edge).
- **Live tab says "tc … link shaping off"**: your WSL 2 kernel has no netem. Handshakes still run, just without added delay or loss.
- **Port 8765 is already used**: change `"8765:8765"` in `docker-compose.yml` to, for example, `"8865:8765"`, and use `http://localhost:8865` in the Live tab.
- **Check the OpenSSL version**: `docker compose exec cld-1 openssl version` should print 3.5.x.
- **Check strongSwan**: `docker compose exec rtr-1 swanctl --version` should print 6.2.0.
- **VPN links show an error**: run `docker compose exec edg-1 tail -n 60 /var/log/charon-twin.log` to see strongSwan's reason.
- **"No such image pqc-twin-node"**: run `docker compose build bridge`, then `docker compose up`.
- **Build fails while downloading strongSwan**: check your internet connection and run the build again. The source comes from download.strongswan.org.

## Files in `testbed/`

`docker-compose.yml` (bridge + 16 nodes; the image is built once) · `Dockerfile` (Debian 13, OpenSSL 3.5, strongSwan 6.2 built from source, Python 3, iproute2) · `ike.py` (VPN: strongSwan config, certificates and the measured IKEv2 handshake) · `topology.json` (which twin links are mirrored, server/client, port) · `bridge.py` (HTTP + SSE API on :8765 and the city PKI) · `agent.py` (one per container: config, outages, netem, reporting) · `srv_worker.py` / `hs_worker.py` (the TLS 1.3 server and the measured client handshake).
