# UDP Encapsulation for WireGuard over TLS (Architecture B)

**Status: EXPERIMENTAL — disabled by default.** Enabling it requires
`--allow-experimental`. Production use of WireGuard in this project is the
native UDP mode (Architecture C).

## 1. The problem

WireGuard transports IP packets in **UDP datagrams** and nothing else. stunnel
carries a **TCP byte stream** protected by TLS. A byte stream has no message
boundaries: if UDP payloads were written to it back-to-back, the receiver
could not tell where one WireGuard packet ends and the next begins. Any
WireGuard-over-TLS design therefore needs:

1. a **framing** layer (record boundaries inside the stream), and
2. UDP endpoints on both sides that WireGuard can talk to.

stunnel alone provides neither. **stunnel does not support WireGuard
directly**, and this project never claims it does.

## 2. Options evaluated

| Option | How it works | Framing | TLS | Maintained | Packaged | Verdict |
|---|---|---|---|---|---|---|
| socat `UDP-LISTEN` ↔ `TCP` | copies payload bytes | **none** | via stunnel | yes | yes | **Rejected** — datagram boundaries are lost; works by accident on idle links and corrupts under load |
| udp2raw | sends UDP inside fake TCP/ICMP headers (raw sockets) | own | **no** (own XOR/AES "encryption") | low activity | no | **Rejected** — not a real TCP stream, cannot be carried by stunnel; non-standard crypto |
| SOCKS5 `UDP ASSOCIATE` (RFC 1928) | proxy relays datagrams | per datagram | no | n/a | various | **Rejected** — data still travels as UDP; solves a different problem |
| OpenVPN instead of WireGuard | TCP mode natively | n/a | yes | yes | yes | Architecture A — the recommended answer when TLS/443 is mandatory |
| wstunnel | UDP over WebSocket or HTTP/2, with its own TLS | WebSocket frames | yes (own) | yes | no (release binaries) | **Viable alternative**; replaces stunnel instead of composing with it; would need its own certificate handling |
| Mullvad **udp-over-tcp** (`udp2tcp`, `tcp2udp`) | each datagram sent as `u16 length ‖ payload` on a TCP connection | **2-byte big-endian length prefix** | via stunnel | yes (Mullvad VPN) | no (Rust crate) | **Selected** |

## 3. Selected design

```text
client:  wg0 ──UDP──▶ udp2tcp (127.0.0.1:51820/udp → 127.0.0.1:51821/tcp)
                     ──TCP──▶ stunnel client (127.0.0.1:51821 → server:443, mTLS)
server:  stunnel server (:443) ──TCP──▶ tcp2udp (127.0.0.1:51822/tcp → 127.0.0.1:51820/udp) ──UDP──▶ wg0
```

* mTLS, CRL checks and certificate lifecycle remain in stunnel (same code
  path as Architecture A).
* WireGuard authentication is unchanged (peers, keys, optional PSK): TLS is an
  outer layer, not a replacement.
* The WireGuard client `Endpoint` is `127.0.0.1:51820`; a host route keeps the
  stunnel TCP connection to the real server off the tunnel.

### Supply chain

The adapter is not packaged by any supported distribution. It must be built
from source at a **pinned version/commit** with `cargo install --locked`; the
resulting binary hashes are recorded in `$SVS_STATE/adapters.sha256` and an
adapter whose hash changed is refused. The build needs network access and is an
explicit, separately confirmed operation.

> **Correction (2026-12-14, build test performed with the owner's authorization).**
> The crate published on crates.io under the name **`udp-over-tcp` is not
> Mullvad's tool**: version 0.1.10 is Jon Gjengset's `jonhoo/udp-over-tcp`
> (MIT/Apache-2.0, single `udp-over-tcp` binary). It built cleanly
> (`cargo install --locked`, Rust toolchain from Debian 13; binary SHA-256
> `c8d649a5…e2495b9`), but its design bonds **one fixed pair of peers** over a
> single TCP connection (`--tcp-listen`/`--tcp-connect`, symmetric
> `--udp-bind`/`--udp-sendto`). A WireGuard *server* with several clients needs
> one UDP socket per accepted TCP connection — which is what Mullvad's
> `tcp2udp` provides. The jonhoo tool is therefore **not suitable** for
> Architecture B on the server side; it was not executed.
>
> Mullvad's implementation (`udp2tcp` / `tcp2udp`) has to be built from its
> source repository at a pinned tag or commit (not from crates.io).

### Mullvad build and end-to-end validation (2026-12-14, authorized by the owner)

| Item | Value |
|---|---|
| Source | `https://github.com/mullvad/udp-over-tcp`, tag `v0.5.0`, commit `8a85dea7df36b969aeeb4f11a92c6c0eeed04c7f` (MIT OR Apache-2.0) |
| Toolchain | `rust:1-slim-trixie` (digest pinned in the manifest), rustc 1.100.1 — v0.5.0 needs rustc ≥ 1.87, Debian 13's 1.85 is too old |
| Build | `cargo build --release --locked --bins --features clap,env_logger` — the optional `statsd` feature (`cadence` dependency) is deliberately not built |
| `Cargo.lock` SHA-256 | `ff12a9c9…a838e14c` (checked before building) |
| `tcp2udp` SHA-256 | `4cd52474…7623e1df34` |
| `udp2tcp` SHA-256 | `83fe2ae1…caa9994b8e7d8` |
| Manifest / rebuild | [`third_party/udp-over-tcp/MANIFEST`](../../third_party/udp-over-tcp/MANIFEST), [`build.sh`](../../third_party/udp-over-tcp/build.sh) (disposable container; binaries never committed) |

`tcp2udp` opens **one UDP socket per accepted TCP connection**, so a single
server instance serves many WireGuard clients — the property the jonhoo crate lacks.

**End-to-end test** — [`tests/integration/wireguard-over-stunnel/run.sh`](../../tests/integration/wireguard-over-stunnel/run.sh):
two clients and one server in separate containers on a dedicated Docker network,
kernel WireGuard, the framework PKI, stunnel mutual TLS with CRL, and a server
nftables policy that accepts **only TCP 443** from the network. Result: **12/12**.

| Check | Result |
|---|---|
| ping through WireGuard → udp2tcp → stunnel (TLS 1.3) → tcp2udp → WireGuard | ok |
| second simultaneous client | ok |
| 4 MiB TCP transfer inside the tunnel, SHA-256 identical | ok |
| UDP packets reaching the server from the network | **0** (all traffic on TCP/443) |
| TLS without a client certificate | refused |
| client certificate revoked (CRL reload) | new TLS session refused, logged "revoked"; other client unaffected |
| `tcp2udp` stopped | tunnel down — no fallback to direct UDP |

Status: **Integration tested** (containers). The mode remains **experimental and
disabled by default** (`--allow-experimental`, and the adapters must match the
manifest hashes): TCP-over-TCP performance under loss has not been characterized,
and the adapter is a third-party binary outside distribution security updates.
The first WireGuard handshake can be lost while `udp2tcp` opens the TCP/TLS
connection; WireGuard retries after 5 s (observed in the test).

## 4. Network engineering consequences

| Topic | Effect in Architecture B | Mitigation |
|---|---|---|
| **TCP-over-TCP / head-of-line blocking** | one lost TCP segment stalls *all* tunnelled flows until retransmission; inner TCP sees latency spikes and may retransmit spuriously | use only where UDP is blocked; prefer Architecture C |
| **MTU** | WireGuard overhead 60 B (IPv4) / 80 B (IPv6) + 2 B framing + TLS record overhead (~22–29 B for TLS 1.3 AES-GCM, amortised) | WireGuard `MTU = 1380` in this mode (1420 native); measure with `ping -M do -s` |
| **MSS** | inner TCP MSS must fit the wg MTU | `tcp option maxseg size set rt mtu` on wg0 (nftables) or `TCPMSS --clamp-mss-to-pmtu` |
| **Fragmentation** | none on the outer path (TCP segments the stream); inner IP fragmentation avoided by the MTU above | keep DF, test PMTUD inside the tunnel |
| **Packet loss** | converted to delay (TCP retransmission) | keepalive + reconnect |
| **Latency** | +1 RTT TCP handshake + 1 RTT TLS 1.3 at (re)connect; jitter under loss | — |
| **Congestion control** | two nested loops (outer TCP, inner TCP) interact badly | BBR on the outer TCP may help; measure, do not assume |
| **Keepalive** | WireGuard `PersistentKeepalive = 25` keeps NAT and the TCP connection warm; stunnel `TIMEOUTidle` must exceed it | values aligned in templates |
| **Reconnection** | if the TCP/TLS connection drops, `udp2tcp` opens a new one on the next datagram; WireGuard re-handshakes transparently | client restart covered by the end-to-end test (revocation scenario) |
| **NAT traversal** | only outbound TCP/443 from the client; no UDP needed | — |

## 5. Compatibility matrix

| Transport                   | Works through TCP/443-only egress | Production status in this project |
|-----------------------------|-----------------------------------|-----------------------------------|
| A: OpenVPN TCP + stunnel     | yes                               | target production (to be integration tested) |
| B: WireGuard + udp-over-tcp + stunnel | yes                      | experimental, disabled by default; integration tested 12/12 (containers) |
| C: WireGuard native UDP      | no                                | target production                 |
| D: OpenVPN native UDP        | no                                | target production                 |
| wstunnel (not implemented)   | yes                               | documented alternative only       |
