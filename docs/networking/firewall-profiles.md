# Firewall profiles

The profile comes from `FIREWALL_PROFILE` (`config/defaults.conf`), or from `FW_PROFILE`
(`config/firewall.conf`). The inputs below are derived from the enabled services.

| Input | Source |
|---|---|
| Transport TCP port(s) | `STUNNEL_ACCEPT_PORT` when stunnel is enabled. `OPENVPN_PORT` when OpenVPN runs over TCP without stunnel. |
| Transport UDP port(s) | `OPENVPN_PORT` with `OPENVPN_PROTO=udp` (architecture D). `WG_PORT` for native WireGuard; not for architecture B, where WireGuard goes inside stunnel. |
| VPN networks / interfaces | `OPENVPN_NETWORK4/NETMASK4`, `OPENVPN_NETWORK6`, `OPENVPN_DEV`; or `WG_ADDRESS4/6`, `WG_INTERFACE` |
| SSH | `SSH_PORT`. Reachable from the VPN networks, plus `FW_MANAGEMENT_CIDRS` (standard and above). |
| Other inputs | `FW_CLIENT_SOURCE_CIDRS`, `FW_VPN_ROUTES`, `FW_TRUSTED_INTERFACES`, `FW_IPV6_POLICY`, `FW_NAT`, `FW_NAT_OUT_INTERFACE`, `FW_LOG_RATE`, `FW_HIGH_NEW_PER_MINUTE`, `FW_HIGH_CONNLIMIT`, `FW_CUSTOM_RULES` |

Every value is validated: ports, CIDRs (host bits are cleared), interface names, rates and
choices. A profile that would leave SSH reachable from nowhere is refused: that happens with
no VPN network and no `FW_MANAGEMENT_CIDRS`.

## Profiles

| | minimal | standard | strict | high | custom |
|---|---|---|---|---|---|
| Established/related accepted, invalid dropped | ✔ | ✔ | ✔ | ✔ (logged) | ✔ |
| Transport port(s) | any source | any source | `FW_CLIENT_SOURCE_CIDRS` if set¹ | as strict + per-source limits² | any source |
| SSH from VPN networks | ✔ | ✔ | ✔ | ✔ | ✔ |
| SSH from `FW_MANAGEMENT_CIDRS` | ✘ | ✔ | ✔ | ✔ | ✔ |
| ICMP echo | accepted | 5/s burst 10 | 5/s | 5/s | 5/s |
| Logging of drops | ✘ | input, rate `FW_LOG_RATE` | input + forward | input + forward + invalid + limits | input |
| Forwarding from VPN clients | only `FW_VPN_ROUTES` (+ NAT egress); no client-to-client; nothing new towards clients | same | same | same | same |
| Operator rules | — | — | — | — | `FW_CUSTOM_RULES` |

1. If the list is empty, a warning says the port stays open to every source.
2. On nftables and iptables, per source address: at most `FW_HIGH_NEW_PER_MINUTE` new
   connections per minute (burst 10), and at most `FW_HIGH_CONNLIMIT` concurrent connections.
   firewalld only has a global limit. UFW uses `ufw limit` (6 per 30 s per source, fixed).

Required ICMPv6 (neighbour discovery, packet-too-big, errors) is always accepted.

## IPv6

`FW_IPV6_POLICY` takes one of two values:
- `filter` (default): IPv6 gets the same policy as IPv4.
- `drop-all`: every IPv6 packet is dropped except on loopback and on trusted interfaces.

## NAT (`FW_NAT=yes`)

- IPv4 clients are masqueraded towards `FW_NAT_OUT_INTERFACE` (default: `EXTERNAL_INTERFACE`,
  then the interface of the default route).
- Forwarding from the VPN to that interface is allowed.
- Packet forwarding itself (`net.ipv4.ip_forward=1`) is enabled by the VPN modules. The
  firewall preflight warns when it is off.
- The firewalld backend requires the NAT interface to be the external interface (zone `svs`).
- UFW refuses NAT.

## Custom profile: `FW_CUSTOM_RULES`

The rules file uses a whitelisted grammar, one rule per line, with `#` comments:

```
allow tcp 8443 from 198.51.100.7     # TCP port from one host / network
allow udp 500                        # from anywhere
deny from 198.51.100.0/24            # evaluated first
```

Any other syntax rejects the whole file. Nothing from it is passed verbatim to a firewall tool.
The base of the profile is the same as standard.

## Example: strict, clients from two networks, NAT

```
FIREWALL_PROFILE=strict
FW_CLIENT_SOURCE_CIDRS=203.0.113.0/24,2001:db8:5::/48
FW_MANAGEMENT_CIDRS=192.0.2.10
FW_NAT=yes
FW_NAT_OUT_INTERFACE=eth0
```

To see the ruleset, run `configure.sh --module firewall --plan`, or `--dry-run`. The
nftables output contains `table inet svs { … }` and no other table.
