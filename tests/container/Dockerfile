# tests/container/Dockerfile — unit/integration test runner (no host access needed).
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      bats bash ca-certificates iproute2 procps python3 python3-pytest sqlite3 openssl \
      openssh-client openssh-server stunnel4 openvpn wireguard-tools nftables iptables mmdb-bin \
      shellcheck diffutils \
    && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash tester
WORKDIR /src
