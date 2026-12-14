# ---- stage 1: build strongSwan 6.2 (ML-KEM key exchange, ML-DSA and RFC 10073 composite certificates in IKEv2)
FROM debian:trixie-slim AS strongswan
ARG SW_VERSION=6.2.0
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config libssl-dev libgmp-dev \
      curl ca-certificates bzip2 \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL "https://download.strongswan.org/strongswan-${SW_VERSION}.tar.bz2" -o /tmp/sw.tar.bz2 \
 && tar -xjf /tmp/sw.tar.bz2 -C /tmp \
 && cd "/tmp/strongswan-${SW_VERSION}" \
 && ./configure --prefix=/usr --sysconfdir=/etc --enable-openssl --enable-ml --enable-compsigs --enable-swanctl \
 && make -j"$(nproc)" \
 && make install DESTDIR=/out

# ---- stage 2: the node image. Debian 13 "trixie" ships OpenSSL 3.5 (native ML-KEM / ML-DSA for TLS 1.3)
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl python3 iproute2 ca-certificates libgmp10 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=strongswan /out/ /
WORKDIR /app
COPY topology.json bridge.py agent.py ike.py hs_worker.py srv_worker.py /app/
