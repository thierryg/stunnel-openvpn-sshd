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

The adapter is not packaged by any supported distribution. The framework
builds it from the crate published by Mullvad at a **pinned version** with
`cargo install --locked`, records the resulting binary hashes in
`$SVS_STATE/adapters.sha256`, and refuses to start an adapter whose hash
changed. The build step needs network access to crates.io and is an explicit,
separately confirmed operation.

> **Verification required:** exact crate feature flags needed to build the
> `udp2tcp`/`tcp2udp` binaries and their command-line options for the pinned
> version. The build could not be executed during Phase 1 (network fetch of
> third-party code not authorised in the development environment).
> Until verified by `tests/integration/test_wireguard_over_stunnel.sh`,
> the module refuses to enable Architecture B.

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
| **Reconnection** | if the TCP/TLS connection drops, `udp2tcp` opens a new one on the next datagram; WireGuard re-handshakes transparently | covered by integration test (planned) |
| **NAT traversal** | only outbound TCP/443 from the client; no UDP needed | — |

## 5. Compatibility matrix

| Transport                   | Works through TCP/443-only egress | Production status in this project |
|-----------------------------|-----------------------------------|-----------------------------------|
| A: OpenVPN TCP + stunnel     | yes                               | target production (to be integration tested) |
| B: WireGuard + udp-over-tcp + stunnel | yes                      | experimental, disabled by default |
| C: WireGuard native UDP      | no                                | target production                 |
| D: OpenVPN native UDP        | no                                | target production                 |
| wstunnel (not implemented)   | yes                               | documented alternative only       |
