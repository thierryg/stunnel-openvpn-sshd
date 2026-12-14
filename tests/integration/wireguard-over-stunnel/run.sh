#!/usr/bin/env bash
# shellcheck disable=SC2015,SC2016  # ok/nok never fail; single-quoted scripts run in the containers
# tests/integration/wireguard-over-stunnel/run.sh — end-to-end test of Architecture B.
#
#   client container                                   server container
#   wg1 10.98.0.2 ─UDP→ udp2tcp 127.0.0.1:51830        stunnel :443 (mTLS, CRL)
#                        └TCP→ stunnel client ═TLS 1.3═▶   └TCP→ tcp2udp 127.0.0.1:51822
#                                                              └UDP→ wg0 10.98.0.1 :51820
# Two disposable containers on a dedicated Docker network; the server firewall (nftables)
# accepts only TCP 443 from the network, so WireGuard can only work through the TLS tunnel.
# Checks: ping across the tunnel, 4 MiB transfer with SHA-256 comparison, no UDP on the wire,
# no access without a client certificate, revoked certificate refused, multi-client.
# Needs: image svs-test:trixie, host wireguard kernel module, adapters in third_party/udp-over-tcp/bin.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
IMAGE=${IMAGE:-svs-test:trixie}
BIN="$ROOT/third_party/udp-over-tcp/bin"
net="svs-uot-net-$$" srv="svs-uot-srv-$$" cli="svs-uot-cli-$$" cli2="svs-uot-cli2-$$"
pass=0 fail=0
ok()   { echo "ok   - $*"; pass=$((pass + 1)); }
nok()  { echo "FAIL - $*"; fail=$((fail + 1)); }
cleanup() { docker rm -f "$srv" "$cli" "$cli2" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; }
trap cleanup EXIT

for b in tcp2udp udp2tcp; do
    want=$(sed -n "s/^UOT_${b^^}_SHA256=//p" "$ROOT/third_party/udp-over-tcp/MANIFEST")
    [[ -x $BIN/$b && $(sha256sum "$BIN/$b" | cut -d' ' -f1) == "$want" ]] \
        || { echo "adapter $b missing or hash mismatch: run third_party/udp-over-tcp/build.sh" >&2; exit 2; }
done
grep -qw "^wireguard" /proc/modules || { echo "host wireguard module not loaded (modprobe wireguard)" >&2; exit 2; }

docker network create --subnet 198.51.100.0/24 "$net" >/dev/null
start() {  # start NAME IP
    docker run -d --name "$1" --hostname "$1" --network "$net" --ip "$2" --cap-add NET_ADMIN --cap-add NET_RAW \
        --sysctl net.ipv4.conf.all.src_valid_mark=1 "$IMAGE" sleep 3600 >/dev/null
    tar -C "$ROOT" --exclude=./.git --exclude=./logs -cf - . | docker exec -i -u root "$1" sh -c 'mkdir -p /svs && tar -C /svs -xf -'
    docker exec -u root "$1" install -m 0755 /svs/third_party/udp-over-tcp/bin/tcp2udp /svs/third_party/udp-over-tcp/bin/udp2tcp /usr/local/bin/
}
X() { local c=$1; shift; docker exec -u root -e SVS_QUIET=1 -e SVS_LOG_DIR=/var/log/svs "$c" bash -c "$*"; }
start "$srv" 198.51.100.10
start "$cli" 198.51.100.20
start "$cli2" 198.51.100.21

# ---------------------------------------------------------------- server: PKI, stunnel, tcp2udp, WireGuard, firewall
LIB='export SVS_ROOT=/svs; source /svs/src/core/bootstrap.sh; source /svs/modules/certificates/module.sh; set +e'
X "$srv" "$LIB; pki_init >/dev/null && SVS_SAN=DNS:$srv,IP:198.51.100.10 pki_issue gw stunnel_server >/dev/null \
    && pki_issue alice stunnel_client >/dev/null && pki_issue bob stunnel_client >/dev/null && echo PKI_OK" | grep -q PKI_OK \
    && ok "framework PKI: server + 2 client certificates" || nok "PKI"
X "$srv" 'set -e; mkdir -p /etc/svs-uot && cd /etc/svs-uot && umask 077
wg genkey > srv.key; wg pubkey < srv.key > srv.pub
cat > stunnel.conf <<CFG
foreground = no
pid = /run/stunnel-uot.pid
output = /var/log/stunnel-uot.log
debug = info
[wg-over-tls]
accept = 198.51.100.10:443
connect = 127.0.0.1:51822
cert = /var/lib/stunnel-vpn-ssh/pki/issued/gw/cert.pem
key = /var/lib/stunnel-vpn-ssh/pki/issued/gw/key.pem
CAfile = /var/lib/stunnel-vpn-ssh/pki/ca-chain.pem
CRLfile = /var/lib/stunnel-vpn-ssh/pki/crl-bundle.pem
verifyChain = yes
requireCert = yes
sslVersionMin = TLSv1.2
options = NO_RENEGOTIATION
CFG
stunnel stunnel.conf
nohup tcp2udp --tcp-listen 127.0.0.1:51822 --udp-forward 127.0.0.1:51820 --nodelay >/var/log/tcp2udp.log 2>&1 &
ip link add wg0 type wireguard && wg set wg0 listen-port 51820 private-key srv.key
ip addr add 10.98.0.1/24 dev wg0 && ip link set wg0 mtu 1280 up
nft -f - <<NFT
table inet uottest {
  chain input { type filter hook input priority 0; policy drop;
    iif lo accept; iifname "wg0" accept; ct state established,related accept
    tcp dport 443 counter accept
    meta l4proto udp counter drop
  }
}
NFT
echo SRV_OK' | grep -q SRV_OK && ok "server: stunnel mTLS → tcp2udp → wg0, nftables allows only TCP 443" || nok "server setup"
SRV_PUB=$(X "$srv" 'cat /etc/svs-uot/srv.pub')

# ---------------------------------------------------------------- clients
client() {  # client CONTAINER CERTNAME WG_IP
    local c=$1 n=$2 ip=$3 pub
    # certificate + key go server → client through a pipe (never written on the host)
    docker exec -u root "$srv" tar -C /var/lib/stunnel-vpn-ssh/pki/issued/"$n" -cf - cert.pem key.pem chain.pem \
        | docker exec -i -u root "$c" sh -c 'umask 077; mkdir -p /etc/svs-uot/tls && tar -C /etc/svs-uot/tls -xf -'
    X "$c" "cd /etc/svs-uot && umask 077 && wg genkey > c.key && wg pubkey < c.key > c.pub
cat > stunnel.conf <<CFG
foreground = no
pid = /run/stunnel-uot.pid
output = /var/log/stunnel-uot.log
client = yes
[wg-over-tls]
accept = 127.0.0.1:51831
connect = 198.51.100.10:443
cert = /etc/svs-uot/tls/cert.pem
key = /etc/svs-uot/tls/key.pem
CAfile = /etc/svs-uot/tls/chain.pem
verifyChain = yes
checkHost = $srv
sslVersionMin = TLSv1.2
CFG
stunnel stunnel.conf
nohup udp2tcp --udp-listen 127.0.0.1:51830 --tcp-forward 127.0.0.1:51831 --nodelay >/var/log/udp2tcp.log 2>&1 &
ip link add wg1 type wireguard && wg set wg1 private-key c.key peer $SRV_PUB endpoint 127.0.0.1:51830 allowed-ips 10.98.0.1/32 persistent-keepalive 15
ip addr add $ip/24 dev wg1 && ip link set wg1 mtu 1280 up"
    pub=$(X "$c" 'cat /etc/svs-uot/c.pub')
    X "$srv" "wg set wg0 peer $pub allowed-ips $ip/32"
}
client "$cli" alice 10.98.0.2
client "$cli2" bob 10.98.0.3

# the first handshake can be lost while udp2tcp opens its TCP/TLS connection: WireGuard
# retries every 5 s, so allow up to ~20 s before declaring failure
ping_ok() { X "$1" "for i in \$(seq 10); do ping -c 1 -W 2 $2 >/dev/null && exit 0; done; exit 1"; }
ping_fails() { X "$1" "ping -c 4 -W 2 -i 0.5 $2 >/dev/null" && return 1 || return 0; }
if ping_ok "$cli" 10.98.0.1; then ok "alice: ping 10.98.0.1 through WireGuard → udp2tcp → TLS → tcp2udp"; else nok "alice ping"; fi
if ping_ok "$cli2" 10.98.0.1; then ok "bob: second simultaneous client (one UDP socket per TCP connection)"; else nok "bob ping"; fi

# bulk transfer through the tunnel
rxf=$(mktemp)
X "$srv" 'head -c 4194304 /dev/urandom > /tmp/blob; sha256sum /tmp/blob | cut -d" " -f1 > /tmp/blob.sum; setsid nohup timeout 90 nc -l -N 10.98.0.1 9000 < /tmp/blob >/dev/null 2>&1 & sleep 1'
X "$cli" 'timeout 60 nc -d 10.98.0.1 9000 > /tmp/blob.rx; sha256sum /tmp/blob.rx | cut -d" " -f1' > "$rxf" 2>/dev/null || true
if [[ $(cat "$rxf" 2>/dev/null) == "$(X "$srv" 'cat /tmp/blob.sum')" ]]; then ok "4 MiB TCP transfer inside the tunnel, SHA-256 identical"; else nok "bulk transfer"; fi
rm -f "$rxf"

# no UDP reached the server from the network; TLS carried everything
udp=$(X "$srv" "nft list chain inet uottest input | sed -n 's/.*udp counter packets \([0-9]*\).*/\1/p'")
tls=$(X "$srv" "nft list chain inet uottest input | sed -n 's/.*tcp dport 443 counter packets \([0-9]*\).*/\1/p'")
if [[ ${udp:-x} == 0 && ${tls:-0} -gt 0 ]]; then ok "on the wire: 0 UDP packets, $tls TCP/443 packets"; else nok "wire check udp=$udp tls=$tls"; fi
if X "$srv" 'grep -qE "TLSv1\.3|TLS 1\.3" /var/log/stunnel-uot.log'; then ok "TLS 1.3 negotiated (stunnel log)"; else nok "TLS 1.3 not seen"; fi

# no client certificate → refused
out=$(X "$cli" 'printf x | timeout 8 openssl s_client -connect 198.51.100.10:443 -CAfile /etc/svs-uot/tls/chain.pem -quiet 2>&1; true')
if grep -qiE 'alert|certificate required|handshake failure' <<< "$out"; then ok "TLS without client certificate refused"; else nok "no-cert connection not refused"; fi

# revocation: revoke bob, reload CRL; bob's next TLS session is refused, alice keeps working
X "$srv" "$LIB; pki_revoke bob keyCompromise >/dev/null && kill -HUP \$(cat /run/stunnel-uot.pid)" || nok "revocation command"
X "$cli2" 'kill $(cat /run/stunnel-uot.pid); pkill udp2tcp; sleep 0.5; cd /etc/svs-uot && stunnel stunnel.conf; nohup udp2tcp --udp-listen 127.0.0.1:51830 --tcp-forward 127.0.0.1:51831 --nodelay >/var/log/udp2tcp.log 2>&1 &' || true
sleep 1
if X "$cli2" "for i in \$(seq 8); do ping -c 1 -W 2 10.98.0.1 >/dev/null && exit 0; done; exit 1"; then nok "revoked client still connects"; else ok "revoked certificate (bob): new TLS session refused"; fi
if X "$srv" 'grep -qi "revoked" /var/log/stunnel-uot.log'; then ok "stunnel logged the revocation"; else nok "no revocation in stunnel log"; fi
if ping_ok "$cli" 10.98.0.1; then ok "alice unaffected by bob's revocation"; else nok "alice broken after revocation"; fi

# adapter supervision: tcp2udp killed → traffic stops (no silent fallback to raw UDP)
X "$srv" 'pkill tcp2udp' || true
if ! ping_fails "$cli" 10.98.0.1; then nok "traffic flowed without tcp2udp"; else ok "tcp2udp stopped → tunnel down (no fallback to direct UDP)"; fi

echo "# Architecture B end-to-end: $pass passed, $fail failed"
((fail == 0))
