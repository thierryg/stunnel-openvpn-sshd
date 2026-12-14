# WireGuard server (wireguard module)

**Status:**
* **Architecture C (native UDP): Implemented · unit tested · integration tested.** The
  container test covers a real `wg0` built with `wg-quick` and handshakes with exported
  client profiles. It also covers a peer added live through `--create-client`, which
  carries traffic, and the same peer revoked live through `--revoke-client`, after which
  its traffic stops while the other peers keep working.
* **Architecture B (WireGuard over stunnel): EXPERIMENTAL, refused by default**. The
  gate is described below; see also `udp-encapsulation.md`.

WireGuard keys are **not certificates**. They have no expiry and no CRL. Revoking a peer
means removing it from every server configuration, which the module does live.

## Files

| File | Mode | Source |
|---|---|---|
| `/etc/wireguard/<WG_INTERFACE>.conf` | 0600 (dir 0700) | regenerated from `$SVS_STATE/wireguard`: server key, `peers/<name>.pub|.addr|.psk` |
| OpenRC only: `/etc/init.d/wg-quick.<if>` | 0755 | `templates/wireguard/wg-quick.openrc.tpl`, if the distribution provides none |

The interface section contains `Address` (v4, plus v6 when enabled), `ListenPort`, `MTU`
and `SaveConfig = false`. There is **no PostUp/PostDown**: forwarding and NAT rules belong
to the firewall module. Each peer has `PublicKey`, `PresharedKey` (when `WG_PSK=yes`) and
`AllowedIPs = <addr>/32[, <addr6>/128]`.

Secrets (the server private key and the PSKs) are written with the shell's `printf`
builtin into a 0600 file. They never pass through argv, the environment or the template
engine. Live changes use `wg set … preshared-key <file>`.

## Service

| Init | Unit | Behavior |
|---|---|---|
| systemd | `wg-quick@<if>` | enable + restart on first installation |
| OpenRC | `wg-quick.<if>` | idem |
| other / none | — | `wg-quick up` directly, with a warning: **not persistent across reboots** |

When the interface is already up, a re-installation applies the configuration with
`wg syncconf <(wg-quick strip …)`, so no session is dropped.

## Live hooks (called by the certificates module)

* `wireguard_add_peer NAME`: re-renders the file (persistence), then
  `wg set <if> peer <pub> preshared-key <psk file> allowed-ips …`, and checks that the peer
  is present.
* `wireguard_remove_peer NAME`: called after `wg_peer_revoke`, which moves the peer to
  `revoked/` and shreds its PSK and key. It re-renders the file, runs
  `wg set <if> peer <pub> remove` followed by `wg syncconf`, and checks that the peer is
  gone.

## Client export

`wireguard_export_client NAME /abs/path.conf` creates a new 0600 file. It never overwrites
an existing file.

* `[Interface]`: `Address` (the peer's /32 and /128), `MTU`, and `PrivateKey` **only when
  the key pair was generated on the server for this peer**. When the client supplied its
  public key (`--wg-pubkey`), a comment tells the client to insert its own key. The server
  private key is never exported.
* `[Peer]`: server `PublicKey`, `PresharedKey`, `Endpoint = WG_ENDPOINT or PUBLIC_ADDRESS
  : WG_PORT` (IPv6 in brackets), `AllowedIPs = WG_NETWORK4[, v6 network][,
  WG_CLIENT_ROUTES]` (split tunnel: the VPN network plus the management routes), and
  `PersistentKeepalive = WG_KEEPALIVE` (omitted when 0).

The profile is secret. Transfer it over an authenticated channel.

## Configuration (config/wireguard.conf)

`WG_INTERFACE`, `WG_TRANSPORT` (`udp` | `uot-tls`), `WG_PORT`, `WG_ADDRESS4`,
`WG_ADDRESS6`, `WG_IPV6` (`auto`: IPv6 only if enabled on the host), `WG_MTU` (1280–1500),
`WG_KEEPALIVE`, `WG_ENDPOINT`, `WG_CLIENT_ROUTES`, `UOT_*` (Architecture B). The peer
address pool (`WG_NETWORK4`, a /24) and `WG_PSK` are in `config/pki.conf`.

Clients reach other networks behind the server only with `SECURITY_IP_FORWARD=yes`
(security module) **and** the corresponding firewall policy.

## Architecture B guard

`WG_TRANSPORT=uot-tls` is accepted only when **both** conditions hold:

1. `ALLOW_EXPERIMENTAL=yes`, and
2. the installed Mullvad udp-over-tcp binaries `UOT_BIN_DIR/tcp2udp` and
   `UOT_BIN_DIR/udp2tcp` (default `/usr/local/libexec/stunnel-vpn-ssh`) match
   `UOT_TCP2UDP_SHA256` / `UOT_UDP2TCP_SHA256` in the pinned manifest
   `third_party/udp-over-tcp/MANIFEST` (tag `v0.5.0`, fixed commit; override with
   `UOT_MANIFEST` for a locally rebuilt manifest the operator approved).

The manifest is parsed as `KEY=value` data and is never sourced. A missing binary stops
the module with exit 65 and a missing manifest also gives 65. A hash mismatch or a
malformed manifest gives exit 67. Each message names the binary and points to
`third_party/udp-over-tcp/build.sh`, which rebuilds the adapter in a disposable container.
When the gate passes, a warning records the adapter tag and commit: the mode stays
**experimental** and is not production validated.

Unit test: `tests/unit/test_wireguard.bats` (refusals, mismatch, malformed manifest). The
real binaries built by `build.sh` pass the gate. The end-to-end WireGuard-over-stunnel test
belongs to `tests/integration/wireguard-over-stunnel/` (not part of this module).

## Test topology note

The test container has `NET_ADMIN` but not `SYS_ADMIN`, so it cannot create network
namespaces. Each client therefore runs its own WireGuard interface inside a **VRF** of the
same namespace, with its own routing table, and the local routing rule is moved after the
l3mdev rule. Server-side transfer counters are checked, which shows that the traffic
really crosses the encrypted tunnel. IPv6 is disabled in the test container, which also
exercises `WG_IPV6=auto` (IPv4-only fallback).
