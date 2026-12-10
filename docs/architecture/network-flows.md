# Network Flows

All ports are defaults from `config/*.conf` and can be changed. Addresses use
documentation ranges: server public address `203.0.113.10`, VPN subnets
`10.99.0.0/24` (OpenVPN) and `10.98.0.0/24` (WireGuard), IPv6 ULA
`fd99::/64`, `fd98::/64`.

## 1. Flow matrix (server side)

| # | Direction | Interface    | Proto/port              | Source                   | Destination            | Purpose                         | Architectures |
|---|-----------|--------------|-------------------------|--------------------------|------------------------|---------------------------------|---------------|
| 1 | in        | external     | TCP/443                 | Internet (or allowlist)  | stunnel                | TLS entry point                 | A, B          |
| 2 | local     | lo           | TCP/1194                | stunnel (127.0.0.1)      | OpenVPN tcp-server     | decrypted OpenVPN stream        | A             |
| 3 | local     | lo           | TCP/51821               | stunnel (127.0.0.1)      | tcp2udp                | framed UDP stream               | B             |
| 4 | local     | lo           | UDP/51820               | tcp2udp (127.0.0.1)      | WireGuard              | WireGuard datagrams             | B             |
| 5 | in        | external     | UDP/51820               | Internet (or allowlist)  | WireGuard              | native WireGuard                | C             |
| 6 | in        | external     | UDP/1194                | Internet (or allowlist)  | OpenVPN                | native OpenVPN                  | D             |
| 7 | in        | tun0 / wg0   | TCP/22                  | VPN clients (admin group)| sshd on VPN address    | administration                  | all           |
| 8 | forward   | tun0/wg0 ↔ tun0/wg0 | any               | VPN client               | other VPN client       | **denied** (client isolation)   | all           |
| 9 | forward   | tun0/wg0 → internal | per policy        | VPN client               | internal networks      | optional, explicit allowlist    | all           |
| 10| in        | external     | TCP/22                  | Internet                 | sshd                   | **denied by default**           | —             |
| 11| out       | external     | TCP/80,443 (OCSP/CRL), UDP/123, DNS | server       | Internet               | revocation fetch, NTP, DNS      | all           |

Loopback flows 2–4 are never reachable from outside: services bind to
`127.0.0.1` **and** the firewall drops packets to `127.0.0.0/8` arriving on
non-loopback interfaces (anti-spoofing; also enforced by the kernel's
martian filtering).

## 2. Architecture A — OpenVPN over stunnel

```mermaid
sequenceDiagram
    autonumber
    participant OC as OpenVPN client
    participant SC as stunnel client (127.0.0.1:1194)
    participant SS as stunnel server (203.0.113.10:443)
    participant OS as OpenVPN server (127.0.0.1:1194/tcp)
    participant SSHD as sshd (10.99.0.1:22)
    OC->>SC: TCP connect 127.0.0.1:1194
    SC->>SS: TCP connect 203.0.113.10:443
    SC->>SS: TLS 1.3 ClientHello
    SS->>SC: ServerHello, server cert (EKU serverAuth), CertificateRequest
    SC->>SS: client cert (EKU clientAuth), Finished
    Note over SS: verifyChain + CRL check<br/>reject revoked/expired/unknown CA
    SS->>OS: TCP connect 127.0.0.1:1194
    OC->>OS: OpenVPN TLS handshake (inside the stunnel TLS)<br/>tls-crypt, client cert, remote-cert-tls server
    Note over OS: crl-verify, push route/ifconfig
    OC->>SSHD: SSH over tun0 (10.99.0.x -> 10.99.0.1:22)
    SSHD->>OC: host certificate (signed by SSH host CA)
    OC->>SSHD: user certificate (principals, validity)
```

Client routing: the OpenVPN client adds `203.0.113.10/32 via <original
gateway>` so that the stunnel transport does not enter the tunnel.

## 3. Architecture B — WireGuard over stunnel (experimental)

```mermaid
flowchart LR
    subgraph Client
      WGC["wg0 client<br/>Endpoint 127.0.0.1:51820"] -->|"UDP"| U2T["udp2tcp<br/>listen 127.0.0.1:51820/udp"]
      U2T -->|"TCP, 2-byte length framing"| STC["stunnel client<br/>127.0.0.1:51821"]
    end
    STC ==>|"TLS 1.3, mutual X.509<br/>TCP/443"| STS["stunnel server"]
    subgraph Server
      STS -->|"TCP 127.0.0.1:51822"| T2U["tcp2udp"]
      T2U -->|"UDP 127.0.0.1:51820"| WGS["wg0 server"]
    end
```

MTU budget (IPv4 underlay): every WireGuard packet becomes a framed record
inside TLS inside TCP. TCP segments the stream, so outer fragmentation does
not occur, but the WireGuard MTU must remain conservative (default 1380 in
this mode; 1420 natively) — see `docs/networking/udp-encapsulation.md`.

## 4. Architecture C — native WireGuard

```mermaid
sequenceDiagram
    participant C as WireGuard client
    participant S as WireGuard server 203.0.113.10:51820/udp
    participant SSHD as sshd 10.98.0.1:22
    C->>S: Handshake initiation (Noise IK, static keys, optional PSK)
    S->>C: Handshake response (only if the client public key is a configured peer)
    Note over S: AllowedIPs = 10.98.0.x/32 binds the peer to its tunnel address
    C->>SSHD: SSH over wg0
```

An unknown public key receives **no answer** at all (WireGuard is silent to
unauthenticated packets), which also defeats scanning.

## 5. Netfilter hook mapping

| Flow            | Netfilter path (server)                                   | Owning chain (nftables backend)            |
|-----------------|-----------------------------------------------------------|--------------------------------------------|
| 1, 5, 6, 10     | PREROUTING → routing (local) → INPUT                      | `inet svs input` (priority filter)         |
| 2–4             | OUTPUT → POSTROUTING → (lo) → PREROUTING → INPUT          | `inet svs input` accepts `iif lo`          |
| 7               | PREROUTING → INPUT on `tun0`/`wg0`                        | `inet svs input`                           |
| 8, 9            | PREROUTING → FORWARD → POSTROUTING                        | `inet svs forward`; NAT in `ip svs_nat postrouting` if enabled |
| 11              | OUTPUT                                                    | not restricted by default profiles (Strict/High Security restrict it) |

## 6. Firewall profiles (summary)

| Profile        | External inbound                         | SSH                              | Forwarding                        | Egress                         | Logging            |
|----------------|------------------------------------------|----------------------------------|-----------------------------------|--------------------------------|--------------------|
| Minimal        | only the selected transport port        | VPN interfaces only              | none                              | open                           | drops, rate-limited|
| Standard       | + ICMP/ICMPv6 essentials, rate limits    | VPN + optional management CIDRs  | client isolation enforced         | open                           | drops              |
| Strict         | + allowlist of client source networks   | VPN, admin subnet of the VPN only| none                              | DNS, NTP, CRL/OCSP, updates    | drops + accepts SSH|
| High Security  | Strict + per-source connection limits, SYN rate limit | VPN + SSH cert only (sshd) | none                          | Strict                         | all decisions      |
| Custom         | from `config/firewall.conf`              | ditto                            | ditto                             | ditto                          | ditto              |
