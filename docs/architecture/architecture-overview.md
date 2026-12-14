# Architecture Overview

**Project:** STUNNEL-VPN-SSH — secure remote administration infrastructure.
**Status of this document:** Phase 1 baseline (normative). Every module must
follow the decisions (ADRs) and the developer contract defined here; deviations
require a new ADR.

## 1. Goal

Give administrators SSH access to Linux servers **only** through an
authenticated, encrypted VPN, optionally wrapped in TLS so that it traverses
networks that only allow TLS on TCP/443, with strong identities at every layer:

| Layer          | Protocol / software          | Identity mechanism                         | Lifecycle owner            |
|----------------|------------------------------|--------------------------------------------|----------------------------|
| Outer transport| TLS 1.2/1.3 (stunnel)        | X.509 certificates, mutual TLS, CRL        | `modules/certificates` (X.509) |
| VPN            | OpenVPN (TLS, X.509) **or** WireGuard (Noise IK, Curve25519 keys) | X.509 (OpenVPN) / static public keys (WireGuard) | `modules/certificates` (X.509), `modules/wireguard` (keys) |
| Filtering      | nftables / iptables / firewalld / UFW | — (policy)                           | `src/firewall`             |
| Administration | OpenSSH                      | OpenSSH certificates signed by an SSH CA, principals, KRL | `modules/certificates` (SSH CA) |

The three identity systems are **distinct** and never conflated: an X.509
certificate is not an SSH certificate, and a WireGuard public key is not a
certificate.

```mermaid
flowchart TB
    ADM["Administrator workstation<br/>stunnel client + VPN client + ssh"] -->|"TLS 1.3 on TCP/443<br/>mutual X.509"| ST["stunnel server<br/>external interface only"]
    ST -->|"127.0.0.1:1194 TCP<br/>Architecture A"| OVPN["OpenVPN server<br/>proto tcp-server, tun0"]
    ST -->|"127.0.0.1:51821 TCP<br/>Architecture B, experimental"| T2U["tcp2udp adapter<br/>udp-over-tcp"]
    T2U -->|"127.0.0.1:51820 UDP"| WG["WireGuard wg0<br/>kernel"]
    ADM -.->|"UDP/51820 direct<br/>Architecture C"| WG
    OVPN --> FW{"Netfilter policy<br/>SSH only from VPN interfaces"}
    WG --> FW
    FW -->|"TCP/22 on VPN address"| SSHD["sshd<br/>ListenAddress = VPN IP<br/>certificates + principals"]
```

## 2. Supported transport architectures

| Id | Chain                                                                 | Status (Phase 1)                                   | Default |
|----|-----------------------------------------------------------------------|----------------------------------------------------|---------|
| A  | TLS (stunnel) → OpenVPN `proto tcp`                                   | target: production                                  | yes, when OpenVPN is chosen |
| B  | TLS (stunnel) → udp-over-tcp → WireGuard                               | **experimental**, disabled unless `--allow-experimental` | no |
| C  | WireGuard native UDP (no stunnel)                                     | target: production                                  | yes, when WireGuard is chosen |
| D  | OpenVPN native UDP (no stunnel)                                       | target: production                                  | when stunnel is disabled |
| E  | No VPN: SSH reachable only from explicit management networks          | supported, not recommended                          | no |

The status of each architecture is updated in
[`docs/installation/distribution-compatibility.md`](../installation/distribution-compatibility.md)
and in `PROGRESS.md` using the four levels required by the project:
**Implemented → Syntax validated → Integration tested → Production validated.**

## 3. Architecture Decision Records

### ADR-001 — OpenVPN over stunnel uses OpenVPN TCP mode bound to loopback

stunnel carries a TCP byte stream; OpenVPN must therefore run `proto
tcp-server` on `127.0.0.1:1194`. Only stunnel is exposed. On the client,
stunnel listens on `127.0.0.1:1194` and OpenVPN uses `remote 127.0.0.1 1194
tcp-client`; a host route to the server's public address via the pre-VPN
gateway (`route <server-ip> 255.255.255.255 net_gateway`) prevents the
tunnel from routing its own transport into itself.
**Consequence:** TCP-over-TCP (documented in `docs/networking/tls-encapsulation.md`).
UDP mode behind stunnel is forbidden.

### ADR-002 — WireGuard over TLS uses Mullvad `udp-over-tcp` + stunnel; experimental

WireGuard only speaks UDP. A TLS tunnel carries a byte stream and does not
preserve datagram boundaries, so a framing adapter is mandatory. Evaluated
options (details in `docs/networking/udp-encapsulation.md`):

| Option                                     | Verdict                                                                    |
|--------------------------------------------|----------------------------------------------------------------------------|
| `socat UDP ↔ TCP`                          | **rejected**: no datagram framing; packets merge/split on the stream        |
| udp2raw                                    | rejected: fake-TCP, no TLS, not a stream protocol stunnel can carry         |
| SOCKS5 UDP ASSOCIATE                       | rejected: the data still travels as UDP datagrams                           |
| wstunnel (WebSocket/HTTP2 over its own TLS)| viable alternative; replaces stunnel rather than composing with it; documented |
| **Mullvad `udp-over-tcp` (`udp2tcp`/`tcp2udp`)** | **selected**: maintained, small Rust code base, explicit 2-byte length framing, composes with stunnel (mTLS stays in stunnel) |

Chain: `wg (UDP 127.0.0.1) → udp2tcp → stunnel client (mTLS) ⇒ stunnel
server → tcp2udp → wg (UDP 127.0.0.1:51820)`. Not packaged by distributions:
built from source at a pinned, checksummed release. The mode stays
**experimental and disabled by default**. Mullvad v0.5.0 was built at a pinned
commit and the end-to-end test (`tests/integration/wireguard-over-stunnel/run.sh`)
passes 12/12 in containers; the mode stays opt-in (`--allow-experimental` plus
adapter hashes matching `third_party/udp-over-tcp/MANIFEST`) because TCP-over-TCP
behaviour under loss is not characterized and the adapter is outside distribution updates. Note: the crates.io crate
named `udp-over-tcp` is a different, single-peer tool (jonhoo); Mullvad's
adapter must be built from its own repository — see
[udp-encapsulation.md](../networking/udp-encapsulation.md#supply-chain).

### ADR-003 — X.509 PKI implemented on `openssl ca`, two-tier

A self-contained OpenSSL CA (index database, serials, CRL numbers) gives the
same behaviour on every distribution, unlike Easy-RSA which is absent from
RHEL base repositories. Two tiers: **root CA** (signs only the intermediate,
can be kept offline) and **issuing intermediate CA** (signs leaf certificates,
issues CRLs). Keys: ECDSA P-384 for CAs, ECDSA P-256 for leaves (universally
supported by OpenSSL 1.1.1+/3.x, stunnel ≥ 5.x, OpenVPN 2.4+). Profiles
(extensions) per usage: `stunnel_server`, `stunnel_client`, `openvpn_server`,
`openvpn_client` — server certificates carry `extendedKeyUsage=serverAuth`
and clients `clientAuth`, so OpenVPN `remote-cert-tls server` and stunnel
`verifyChain` reject role confusion. **Revocation ≠ deletion**: deleting a file
never revokes; revocation updates the CA database and the CRL, which every
service checks.

### ADR-004 — Secrets never live in the repository

Runtime layout (overridable through environment variables for tests):

| Variable         | Default                               | Content                                   | Mode |
|------------------|---------------------------------------|-------------------------------------------|------|
| `SVS_ROOT`       | repository checkout                   | code, templates, docs                      | —    |
| `SVS_ETC`        | `/etc/stunnel-vpn-ssh`                | effective framework configuration          | 0750 |
| `SVS_STATE`      | `/var/lib/stunnel-vpn-ssh`            | PKI (`pki/`), WireGuard keys, journal      | 0700 |
| `SVS_BACKUP_DIR` | `/var/backups/stunnel-vpn-ssh`        | pre-change backups, encrypted archives     | 0700 |
| `SVS_LOG_DIR`    | `$SVS_ROOT/logs`                      | structured logs, reports                   | 0700 |

`pki/` in the repository contains only documentation and a `.gitignore` that
ignores everything else. Private keys are created under `umask 077`, never
passed on command lines, never logged.

### ADR-005 — One firewall backend, own namespace, never flush foreign rules

The framework detects the active manager (firewalld, UFW, native nftables,
iptables) and modifies **only one** of them. It owns:
nftables table `inet svs` · iptables chains `SVS-INPUT`/`SVS-FORWARD` (one jump
rule each) · firewalld policy/zone objects prefixed `svs-` · UFW rules
commented `svs`. It never flushes the ruleset. Every change: save → render →
validate (`nft -c`, `iptables-restore --test`) → show diff → apply with timed
rollback → post-check.

### ADR-006 — OpenSSH hardening through a drop-in, with a self-test before commit

When `sshd` supports `Include` (OpenSSH ≥ 8.2) the framework writes
`/etc/ssh/sshd_config.d/10-svs.conf` (first-match semantics: it must sort
before distribution drop-ins); otherwise it refuses to edit `sshd_config`
unless explicitly authorised. Procedure: back up → `sshd -t` → `sshd -T`
assertions → reload (not restart; existing sessions survive) → open a **new**
SSH connection with a dedicated test identity → on failure, restore and
reload automatically. Default: no direct public SSH; `ListenAddress` is the
VPN address.

### ADR-007 — Init-system abstraction

Detected from PID 1 and tooling: systemd, OpenRC, SysVinit, runit. s6 and
others are reported as unsupported for service generation (no misleading
units). systemd units are hardened per service and verified with
`systemd-analyze verify`; sandboxing directives incompatible with a service
(e.g. `PrivateDevices=` for OpenVPN which needs `/dev/net/tun`) are omitted
and documented.

### ADR-008 — Logging

One line per event in `logfmt`
(`ts= host= op= module= action= level= result= msg=`) in
`$SVS_LOG_DIR/svs.log` (0600), plus a human report per operation. A redaction
filter removes PEM blocks and `key=`/`password=`/`token=` values before
anything is written.

### ADR-009 — Change journal and rollback

Every file written by the framework goes through `cfg_install_file`, which
backs up the previous content (or records its absence) in
`$SVS_BACKUP_DIR/<op-id>/` and appends to a journal. `bk_rollback <op-id>`
restores exactly those files. Firewall and sshd have their own live rollback
timers (ADR-005, ADR-006).

### ADR-010 — Encrypted backups with age

`backup.sh --encrypted` produces `*.tar.age` for one or more `age`
recipients (public keys); GnuPG is the fallback when `age` is unavailable.
No symmetric passphrase is ever accepted on the command line.

### ADR-011 — Access traceability with cross-layer correlation and GeoIP

Every access (successful or failed) to stunnel, OpenVPN, WireGuard and SSH
is recorded as a session in a local SQLite store (`$SVS_STATE/access/access.db`,
0600). Behind stunnel, OpenVPN only sees `127.0.0.1`; the real client address
is recovered by matching the stunnel upstream source port with OpenVPN's
`trusted_port`. SSH reached through the VPN is linked to the VPN session that
owned the tunnel address. GeoIP uses operator-provided MaxMind DB files read by
a dependency-free reader. Client hostname/OS are recorded as *declared by the
client* and never treated as authentication. Alerts go to syslog
(`auth.warning`) and `alerts.jsonl` for SIEM ingestion. Details:
[access-traceability.md](../monitoring/access-traceability.md).

## 4. Developer contract

### 4.1 Code layout

```text
bin/            entry points (CLI). Parse/validate arguments, then call modules.
ui/             dialog/whiptail menus; never contain business logic.
src/core/       bootstrap (strict mode, traps, paths), op-id, errors, confirm
src/logging/    log_* functions, redaction, reports
src/validation/ val_* argument and value validators
src/common/     tpl_render, cfg_install_file, backup journal, temp files, locks
src/package/    os_detect + pkg_* abstraction
src/service/    svc_* abstraction (systemd/OpenRC/SysV/runit)
src/firewall/   fw_* abstraction + backends
src/networking/ net_* helpers (interfaces, addresses, routes, port checks)
modules/<m>/    module.sh implementing the module interface below
templates/      configuration templates ({{VARIABLE}} placeholders)
config/         framework defaults (shell-sourceable KEY=value, validated)
```

### 4.2 Module interface

Each `modules/<m>/module.sh` defines, with the module name as prefix:

| Function            | Contract                                                                   |
|---------------------|----------------------------------------------------------------------------|
| `<m>_describe`      | one-line description                                                        |
| `<m>_preflight`     | read-only checks; returns non-zero with explanations if impossible          |
| `<m>_plan`          | prints what would change (no side effect)                                   |
| `<m>_install`       | installs packages through `pkg_install`                                     |
| `<m>_configure`     | renders and installs configuration through `cfg_install_file`               |
| `<m>_postcheck`     | emits `[OK]`/`[WARN]`/`[FAIL]` through `pc_*`; returns non-zero on FAIL     |
| `<m>_status`        | read-only status                                                            |
| `<m>_uninstall`     | removes what the module installed; supports dry-run                         |

### 4.3 Shell rules

`set -Eeuo pipefail`, `umask 077` for anything touching secrets, all
variables quoted, no `eval`, no unvalidated input reaching a command, temp
files through `tmp_make` (cleaned by trap), shellcheck-clean, every write
honours `SVS_DRY_RUN=1`.

### 4.4 Confirmations

Interactive: explicit typed confirmation. Non-interactive: `--yes` confirms
ordinary changes; changes that can cut administrative access (sshd, firewall
policy) additionally require the live rollback confirmation (a new session
touching a confirmation file) — they are never silently bypassed.

## 5. Related documents

* [Network flows](network-flows.md) · [Trust boundaries](trust-boundaries.md) · [Threat model](threat-model.md)
* [UDP encapsulation analysis](../networking/udp-encapsulation.md)
