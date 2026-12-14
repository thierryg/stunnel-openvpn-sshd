# STUNNEL-VPN-SSH — Secure Remote Administration Infrastructure

A modular Bash framework (with an ncurses UI and a non-interactive CLI) that
deploys, hardens, audits and traces a **remote administration entry point**:

```
admin workstation ──TLS 1.2/1.3, mutual TLS (stunnel :443)──▶ OpenVPN (loopback) ──▶ SSH (VPN address only)
                  └──── or WireGuard (UDP) / OpenVPN (UDP) when TLS camouflage is not needed ────┘
```

> **Project status: `0.1.0-dev` — under active development.**
> Every feature below carries a status. Nothing is claimed beyond what has been
> tested. See [PROGRESS.md](PROGRESS.md) for the detailed tracking.
>
> | Status | Meaning |
> |---|---|
> | ✅ **Tested** | implemented, shellcheck/py_compile clean, unit and container integration tests pass |
> | 🟡 **Partial** | part of the feature is implemented and tested |
> | 🔜 **Planned** | designed (architecture/ADR), not implemented yet |
> | 🧪 **Experimental** | disabled by default, needs `--allow-experimental` |
>
> No feature is **production validated** yet (that requires a real host deployment).

---

## Table of contents

1. [Role and goals](#1-role-and-goals)
2. [Features](#2-features)
3. [Supported architectures](#3-supported-architectures)
4. [Supported distributions](#4-supported-distributions)
5. [Local installation](#5-local-installation)
6. [User and identity management](#6-user-and-identity-management)
7. [Access traceability, search and map](#7-access-traceability-search-and-map)
8. [Infrastructure as Code: Ansible](#8-infrastructure-as-code-ansible)
9. [Infrastructure as Code: SaltStack](#9-infrastructure-as-code-saltstack)
10. [Safety model](#10-safety-model)
11. [Repository layout](#11-repository-layout)
12. [Tests](#12-tests)
13. [Documentation](#13-documentation)

---

## 1. Role and goals

STUNNEL-VPN-SSH gives administrators **one hardened, auditable path** to reach
servers, without exposing SSH to the Internet:

- **Reachability through restrictive networks.** The VPN can be carried inside
  TLS on TCP 443 by stunnel, which looks like ordinary HTTPS to middleboxes.
- **Strong identities.** Mutual TLS uses X.509 certificates from a dedicated
  two-tier PKI. OpenSSH uses short-lived user certificates from an SSH
  certificate authority. Revocation works everywhere (CRL, OpenSSH KRL,
  WireGuard peer removal).
- **No SSH on the Internet by default.** `sshd` listens on the VPN address only.
  A break-glass management network can be allowed explicitly.
- **Safe changes on production hosts.** Every change follows the same sequence:
  plan, then backup, validation, apply, post-checks and automatic rollback on
  failure. Nothing is modified silently, and no change can lock the
  administrator out.
- **Traceability.** You can answer who connected, when, from which IP and
  location, and with which device ([§7](#7-access-traceability-search-and-map)).
- **Portability.** Distribution, package manager, init system and firewall
  manager are detected, never assumed.
- **Reproducibility.** The same deployments can be expressed in Ansible or
  SaltStack.

Non-goals: it is not a general-purpose VPN concentrator for thousands of
users, and it does not replace an EDR or SIEM. It feeds them.

## 2. Features

| Area | Feature | Status |
|---|---|---|
| Core | Strict Bash (`set -Eeuo pipefail`), no `eval`, input validation, `umask 077` on sensitive paths | ✅ |
| Core | Configuration as data (`KEY=value`, never sourced), precedence defaults < `/etc` < environment | ✅ |
| Core | Eval-free template engine; fails on any unresolved placeholder | ✅ |
| Core | Change journal per operation, atomic file install, **rollback by operation id**, dry-run with diffs | ✅ |
| Core | Explicit confirmations; lockout-prone changes need the operation id, `--yes` alone is not enough | ✅ |
| Logging | logfmt logs (`logs/svs.log`, 0600) with **secret redaction** (PEM, keys, passwords, tokens, WireGuard keys), rotation | ✅ |
| Logging | Post-check lines `[OK]`/`[WARN]`/`[FAIL]` with cause and diagnostic command, `logs/installation-report-*.txt` | ✅ |
| Platform | Distribution detection and support policy, compatibility report ([§4](#4-supported-distributions)) | ✅ |
| Platform | Package abstraction (apt, dnf/yum, zypper, pacman, apk, xbps, emerge); uninstall removes only packages the framework installed | ✅ (unit tested) |
| Platform | Init abstraction: systemd, OpenRC, SysVinit, runit; s6 reported unsupported | ✅ (unit tested) |
| Platform | System inspection: CPU, memory, disk, init, firewall manager, SELinux/AppArmor, Secure Boot, interfaces, routes, existing VPN/SSH | ✅ |
| Traceability | **accesstrail**: sessions, cross-layer correlation, GeoIP, search, alerts, map, live dashboard | ✅ (container) |
| PKI | X.509 two-tier CA (`openssl ca`), ECDSA P-384/P-256, EKU profiles, CSR signing, key-reuse refusal, CRL bundle | ✅ (real mTLS handshake test) |
| PKI | SSH CA: user and host certificates, principals, validity, source-address, **KRL** | ✅ (real sshd test) |
| PKI | WireGuard identities (keys, PSK, address allocation, revocation) | ✅ (unit tested) |
| Services | stunnel (TLS 1.2+/1.3, mutual TLS, CRL), OpenVPN (TCP behind stunnel, or UDP), WireGuard | 🔜 Phase 4 |
| Services | OpenSSH hardening via drop-in, `sshd -t`/`-T`, test of a new session, timed automatic rollback | 🔜 Phase 4 |
| Firewall | nftables / iptables / ip6tables / firewalld / UFW backends, own namespace, never flushes foreign rules; profiles Minimal → High Security | 🟡 detection only |
| Ops | `install`, `uninstall`, `healthcheck`, `backup` (age-encrypted), `restore`, `audit` CLIs; ncurses menus | 🟡 `status.sh`, `configure.sh`, `access.sh` done |
| IaC | Ansible (12 roles, playbooks, Vault, check/diff mode) | 🔜 Phase 7 |
| IaC | SaltStack (states, pillar, encrypted secrets) | 🔜 Phase 7 |
| Audit | shellcheck, bats, pytest, ansible-lint, yamllint, OpenSCAP, lynis, nmap, ssh-audit, TLS scans | 🟡 shellcheck, bats, pytest |

## 3. Supported architectures

| Id | Transport | Status |
|---|---|---|
| **A** | Client → **stunnel (TLS, TCP 443)** → OpenVPN `proto tcp-server` on `127.0.0.1:1194` → SSH on the VPN address | 🔜 recommended default |
| **B** | WireGuard → UDP-over-TCP adapter (Mullvad `tcp2udp`/`udp2tcp`, built from source) → stunnel | 🧪 experimental, disabled — the crates.io crate of the same name is a different single-peer tool ([study](docs/networking/udp-encapsulation.md#supply-chain)) |
| **C** | Native WireGuard (UDP 51820) | 🔜 |
| **D** | Native OpenVPN (UDP 1194) | 🔜 |
| **E** | No VPN: SSH restricted to management networks | 🔜 |

OpenVPN and WireGuard are chosen independently (`--vpn openvpn|wireguard`).
UDP OpenVPN is never placed behind a TCP stunnel listener. WireGuard is never
described as "supported by stunnel" without the UDP-over-TCP adapter.

Default address plan: OpenVPN `10.99.0.0/24` / `fd99::/64`, WireGuard
`10.98.0.0/24` / `fd98::/64`.

## 4. Supported distributions

Detection reads `os-release(5)` (`ID`, `ID_LIKE`, `VERSION_ID`). An
unsupported distribution is **reported, never pretended supported**: the
framework stops with a compatibility report (exit code 65).

| Family | Distributions / releases | Package manager | Support level |
|---|---|---|---|
| Debian | Debian 11, 12, 13 · Ubuntu 20.04, 22.04, 24.04, 26.04 LTS · Linux Mint · LMDE | apt | **supported** |
| Red Hat | RHEL, Rocky, AlmaLinux, Oracle Linux, CentOS Stream 8 / 9 / 10 · Fedora ≥ 39 | dnf (EPEL for OpenVPN on EL) | **supported** |
| SUSE | openSUSE Leap / Tumbleweed · SLES 15 | zypper | **supported** |
| Arch | Arch Linux · Manjaro · EndeavourOS | pacman | **supported** |
| Gentoo | Gentoo | emerge | **limited** (`--allow-limited`; USE flags must enable required features) |
| Alpine | Alpine Linux | apk | **limited** (OpenRC integration) |
| Void | Void Linux | xbps | **limited** (runit integration) |
| — | NixOS | nix | **unsupported**: declarative system; use the NixOS `services.*` options |
| — | Slackware | slackpkg | **unsupported**: no supported service integration |
| — | Clear Linux | swupd | **unsupported**: stunnel bundle not verified |
| — | CentOS 7, Debian ≤ 10, non-LTS Ubuntu | — | **unsupported** (end of life) |

"Supported" means the package names, paths and service names are mapped
([config/distributions.conf](config/distributions.conf)), detection is unit
tested with 19 `os-release` fixtures, and **detection plus the existence of every
mapped package were verified in 14 official images** (Debian, Ubuntu, Rocky,
Alma, Oracle, Fedora, openSUSE Leap/Tumbleweed, Arch, Alpine, NixOS) — see
[docs/installation/supported-distributions.md](docs/installation/supported-distributions.md).
Full module installation is integration tested on Debian 13 (containers).

```bash
./bin/status.sh --system          # what was detected, and the support level
```

## 5. Local installation

### 5.1 Requirements on the managed host

| Requirement | Why | Install |
|---|---|---|
| Linux, root access | service/system configuration | — |
| Bash ≥ 4.4, coreutils, `diff`, `awk`, `sed` | framework | base system |
| `iproute2` (`ip`, `ss`) | inspection, post-checks | base system |
| Python ≥ 3.8 with `sqlite3` (stdlib only) | access traceability | `python3` |
| OpenSSL | PKI, TLS checks | `openssl` |
| `curl` | optional GeoIP download | `curl` |
| `dialog` or `whiptail` | optional ncurses UI | `dialog` |

Service packages (stunnel, OpenVPN, WireGuard tools, OpenSSH server,
nftables, age) are **installed by the framework itself** after confirmation,
with the names mapped per distribution. Examples of the mapping:

| Logical package | Debian / Ubuntu | RHEL / Fedora | openSUSE | Arch | Alpine |
|---|---|---|---|---|---|
| stunnel | `stunnel4` | `stunnel` | `stunnel` | `stunnel` | `stunnel` |
| OpenVPN | `openvpn` | `openvpn` (EPEL on EL) | `openvpn` | `openvpn` | `openvpn` |
| WireGuard | `wireguard-tools` | `wireguard-tools` | `wireguard-tools` | `wireguard-tools` | `wireguard-tools` |
| OpenSSH | `openssh-server` | `openssh-server` | `openssh-server` | `openssh` | `openssh-server` |
| age | `age` | `age` (EPEL) | `age` | `age` | `age` |

Prerequisites by hand, if you prefer to install them before running the framework:

```bash
# Debian / Ubuntu / Mint
sudo apt-get update && sudo apt-get install -y --no-install-recommends \
     bash python3 openssl iproute2 curl dialog git
# RHEL / Rocky / Alma / Oracle (EPEL needed later for OpenVPN and age)
sudo dnf install -y bash python3 openssl iproute curl dialog git epel-release
# Fedora
sudo dnf install -y bash python3 openssl iproute curl dialog git
# openSUSE / SLES
sudo zypper --non-interactive install bash python3 openssl iproute2 curl dialog git
# Arch / Manjaro / EndeavourOS
sudo pacman -S --needed bash python openssl iproute2 curl dialog git
```

### 5.2 Get the framework

```bash
git clone git@github.com:thierryg/stunnel-openvpn-sshd.git
cd stunnel-openvpn-sshd
./bin/status.sh --system          # read-only inspection: nothing is changed
```

### 5.3 Install

Each module is installed through the same safe sequence: **plan → confirmation → backup → apply → post-checks → report** (with rollback on failure).

Available now:

```bash
sudo ./bin/configure.sh --list-modules                     # what is implemented
sudo ./bin/configure.sh --module accesstrail --plan        # show the plan, change nothing
sudo ./bin/configure.sh --module accesstrail --dry-run     # run everything, show diffs, change nothing
sudo ./bin/configure.sh --module accesstrail               # interactive: type "yes" to apply
sudo ./bin/configure.sh --module accesstrail --yes         # non-interactive
sudo ./bin/configure.sh --module accesstrail --uninstall   # journaled removal
```

Target interface (🔜 Phases 2–4):

```bash
sudo ./bin/install.sh --mode server --vpn openvpn --enable-stunnel     # Architecture A
sudo ./bin/install.sh --mode server --vpn wireguard                    # Architecture C
sudo ./bin/install.sh --mode client --vpn openvpn --enable-stunnel
sudo ./bin/configure.sh --module ssh
./bin/healthcheck.sh --all
./bin/audit.sh --full
sudo ./bin/backup.sh --encrypted
sudo ./bin/restore.sh --file backup.tar.age
sudo ./bin/uninstall.sh --dry-run
sudo ./ui/main-menu.sh                                                  # ncurses UI
```

### 5.4 Where things go

| Path | Content | Mode |
|---|---|---|
| `/etc/stunnel-vpn-ssh/` | site configuration overriding `config/*.conf` | 0750 |
| `/var/lib/stunnel-vpn-ssh/` | state: PKI private material, access database, GeoIP | **0700** |
| `/var/backups/stunnel-vpn-ssh/<op-id>/` | backups of every changed file + journal | 0700 |
| `/var/spool/stunnel-vpn-ssh/access/` | OpenVPN hook drop box | 1730 |
| `<repo>/logs/` | `svs.log`, installation reports | 0700 |

Private keys and CA material are **never** stored in the Git repository ([.gitignore](.gitignore) enforces this).

### 5.5 Rollback

```bash
sudo ls /var/backups/stunnel-vpn-ssh/                       # one directory per operation id
sudo bash -c 'source src/core/bootstrap.sh; bk_rollback <op-id>'
```

`restore.sh --rollback <op-id>` will wrap this (🔜).

## 6. User and identity management

| Operation | Status |
|---|---|
| Create credentials (X.509, WireGuard, SSH certificate) | ✅ tested |
| Revoke every credential of a user, with verification | ✅ tested (CRL/KRL); live application to running services arrives with the service modules (Phase 4) |
| List certificates, SSH certificates, WireGuard peers | ✅ |
| Unix accounts (create, lock, delete) | 🔜 Phase 4 (`users` module, [design](modules/users/DESIGN.md)) |

Initialize the authorities once:

```bash
sudo ./bin/configure.sh --module certificates --plan
sudo ./bin/configure.sh --module certificates         # root + issuing CA, SSH user/host CA, CRL, KRL
```

### 6.1 Identities

One administrator usually holds several credentials. Each is tracked separately:

| Credential | Issued by | Lifetime | Revocation |
|---|---|---|---|
| X.509 client certificate (stunnel + OpenVPN, EKU `clientAuth`) | issuing CA (`openssl ca`) | 365 days (`PKI_CLIENT_DAYS`) | **CRL bundle** (issuing + root CRL, checked at every level) |
| SSH user certificate | SSH user CA (key ID `user@host`, principals, optional `source-address`) | short (default `+8h`) | **KRL**: serials **and** public keys; a revoked key can never be signed again |
| WireGuard peer key (not a certificate) | generated here or supplied by the peer, with a PSK | until revoked | **peer removal**; the secrets are destroyed and an audit copy kept |
| Unix account | `users` module | — | lock + expiry, then deletion (🔜) |

Private keys should stay on the client. Provide only the public part with
`--csr`, `--wg-pubkey` or `--ssh-pubkey`. Without one, the key is generated on
the server (P-256, mode 0600 under `/var/lib/stunnel-vpn-ssh`, never logged).
A public key can be certified only once, and never for two identities. A CSR
cannot choose its subject or request extensions (`copy_extensions = none`).

### 6.2 Add a user

```bash
# Recommended: the client generates its key and sends a CSR
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout alice.key -subj "/CN=alice" -out alice.csr          # on the client
sudo ./bin/configure.sh --create-client alice --vpn openvpn --csr alice.csr \
        --ssh-pubkey alice_ed25519.pub --principals alice --validity +8h --client-host laptop-01

# WireGuard peer (public key generated on the device)
sudo ./bin/configure.sh --create-client alice-phone --vpn wireguard --wg-pubkey 'BASE64KEY='

sudo ./bin/configure.sh --list-certificates
```

Each creation:
- validates the name (`[A-Za-z0-9][A-Za-z0-9_.-]{0,62}`);
- refuses a second active certificate for the same name;
- verifies the new certificate (chain, CRL and purpose);
- writes an identity report to `logs/`.

### 6.3 Revoke a user (access must stop now)

```bash
sudo ./bin/configure.sh --revoke-client alice --reason keyCompromise
```

Revocation covers **every** credential of the name, and each step is
checked with an `[OK]`/`[FAIL]` line:

- **X.509:** `openssl ca -revoke` and a regenerated CRL bundle. A real TLS handshake with the revoked certificate is refused, as shown by the tests.
- **SSH:** the serials and public keys go into the KRL. A real `sshd` refuses the next login, as shown by the tests.
- **WireGuard:** the peer is removed from the registry and its PSK and private key are destroyed.
- **Running services:** stunnel and OpenVPN reload the CRL, active OpenVPN sessions are killed, `wg set … remove` drops the peer. This is applied by the service modules (🔜 Phase 4). Until then the revocation report shows an explicit `[WARN] … not applied to running services`.

> Deleting a certificate file is **not** revocation: an issued certificate
> stays valid until it expires unless it is in the CRL/KRL.

The CRL has a limited validity (`PKI_CRL_DAYS`, 30 days). Refresh it with
`configure.sh --refresh-crl`; the service modules will schedule this. The
root key can be moved offline with `pki_root_offline`.

### 6.4 Delete a user (🔜 Phase 4)

Deletion runs **only after** revocation:
1. The account is locked and expired (`usermod -L`, `chage -E 0`).
2. Every credential is revoked, as in §6.3.
3. The home directory is archived (encrypted), then the account is deleted.
4. Certificates stay in the PKI index as *revoked*, and access records stay until the retention period ends.

Certificate-only accounts are created with the password field `*`, not `!`:
OpenSSH refuses "locked" accounts even with a valid certificate. The tests
reproduce this.

## 7. Access traceability, search and map

✅ **Tested in container.** Full documentation: [docs/monitoring/access-traceability.md](docs/monitoring/access-traceability.md).

For every access to stunnel, OpenVPN, WireGuard or SSH, successful or failed:

| Question | Recorded |
|---|---|
| **Who** | user / certificate CN / WireGuard peer, certificate serial, SSH key ID |
| **From when to when** | start, end, duration, bytes |
| **From where** | public origin IP (also behind stunnel, by **correlation** stunnel → OpenVPN → SSH), city, country, coordinates, AS |
| **Which client** | hostname and OS as declared by the OpenVPN client (`IV_PLAT`, `UV_HOSTNAME`), SSH certificate key ID `user@host` |

```bash
./bin/access.sh active                                  # who is connected now
./bin/access.sh search --user alice --since 30d
./bin/access.sh search --ip 81.10.0.0/16 --format csv
./bin/access.sh search --country CN --status failed --since 24h
./bin/access.sh show 1234                               # session and the sessions that carried it
./bin/access.sh stats --since 7d
./bin/access.sh alerts                                  # brute force, revoked credential, impossible travel, new country, off-hours
./bin/access.sh map --out /root/access-map.html         # self-contained map (OpenStreetMap / offline)
./bin/access.sh serve                                   # live map on 127.0.0.1 + token (use ssh -L)
./bin/access.sh geoip-update --provider dbip --accept-license
```

Some details are approximate or declared by the client:
- Geolocation is approximate.
- Hostname and OS are declared by the client: useful when investigating, but not proof of anything.
- WireGuard sends no client information.

Alerts go to syslog (`auth.warning`) and to `alerts.jsonl` for SIEM tools (Wazuh, Elastic, …). Retention defaults to 180 days, because these records are personal data.

## 8. Infrastructure as Code: Ansible

> 🔜 **Phase 7.** The layout is fixed; the content is not written yet.

The Ansible deployment applies the **same templates and the same safety
rules** as the Bash framework (same Jinja2-equivalent configuration, same
post-checks), so a host can be managed either way.

```
ansible/
├── inventory/          production.yml, staging.yml (no secret in inventories)
├── group_vars/         all.yml, vpn_servers.yml, …  (vault-encrypted secrets in vault.yml)
├── host_vars/
├── roles/              common, packages, firewall, pki, stunnel, openvpn, wireguard,
│                       openssh, users, accesstrail, backup, audit          (12 roles)
├── playbooks/          site.yml, server.yml, client.yml, pki.yml, users.yml,
│                       revoke.yml, firewall.yml, ssh.yml, accesstrail.yml,
│                       backup.yml, audit.yml, uninstall.yml                (12 playbooks)
└── templates/
```

Planned usage:

```bash
cd ansible
ansible-vault create group_vars/all/vault.yml                     # secrets never in clear text
ansible-playbook -i inventory/production.yml playbooks/site.yml --check --diff   # dry run
ansible-playbook -i inventory/production.yml playbooks/site.yml --limit vpn01
ansible-playbook -i inventory/production.yml playbooks/users.yml -e user=alice -e action=add
ansible-playbook -i inventory/production.yml playbooks/revoke.yml -e user=alice
```

Rules:
- Every role is idempotent and supports `--check --diff`.
- SSH and firewall changes use `async` + a timed rollback, and confirm with a fresh connection before committing (no lockout).
- CA private keys stay on the PKI host or in Vault. They are never distributed to managed hosts.
- Remote changes ask for confirmation unless explicitly told otherwise.

Quality gates: `ansible-lint`, `yamllint`, and Molecule scenarios in containers.

## 9. Infrastructure as Code: SaltStack

> 🔜 **Phase 7.** The layout is fixed; the content is not written yet.

```
saltstack/
├── salt/
│   ├── top.sls
│   └── svs/            init.sls, packages.sls, firewall.sls, pki.sls, stunnel.sls,
│                       openvpn.sls, wireguard.sls, openssh.sls, users.sls,
│                       accesstrail.sls, backup.sls, audit.sls
└── pillar/
    ├── top.sls
    └── svs/            defaults.sls, users.sls, secrets.sls (GPG-renderer encrypted)
```

Planned usage:

```bash
salt 'vpn*' state.apply svs test=True          # dry run with changes shown
salt 'vpn*' state.apply svs
salt 'vpn01' state.apply svs.users pillar='{"svs": {"user": "alice", "action": "revoke"}}'
salt-call --local state.apply svs test=True    # masterless
```

Rules:
- Secrets live in pillar and are encrypted with the `gpg` renderer. Plain-text secrets in pillar or state files are rejected by CI.
- States use `onchanges`/`watch` so that only real changes reload services.
- Post-checks run as `cmd.run` states with `unless`/`onlyif` guards.
- SSH and firewall states use the same timed-rollback mechanism as the Bash framework.

## 10. Safety model

- **Never silently modify production:** each change is planned and confirmed, backed up and journaled, and has a rollback.
- **Never overwrite** existing SSH, VPN, firewall or TLS configuration without explicit authorization and a backup.
- **No lockout:** SSH changes are applied as a drop-in and checked with `sshd -t` and `sshd -T`. The current session is kept, a new connection is tested, and the change rolls back automatically on timeout. Firewall changes use the same timed confirmation.
- **No insecure defaults:**
  - TLS ≥ 1.2, mutual TLS, CRL;
  - SSH: no password, no root login, no forwarding;
  - SSH is not exposed to the Internet;
  - SELinux and AppArmor are never disabled.
- **One firewall manager** is modified at a time. The framework uses its own table/chains and never flushes foreign rules (Docker, firewalld zones, etc.).
- **Secrets:** never in Git, logs, command-line arguments or inventories. Files are 0600 and logs are redacted.
- **Non-interactive mode never bypasses security confirmations.** `--yes` covers ordinary changes. Lockout-prone changes also require the operation id.

Reporting a vulnerability: see `SECURITY.md` (🔜 Phase 10).

## 11. Repository layout

```
bin/            entry points (status.sh, configure.sh, access.sh, …)
src/            libraries: core, common, logging, validation, package, service, firewall, networking
modules/        stunnel, openvpn, wireguard, openssh, certificates, users, security, accesstrail
ui/             ncurses menus (dialog / whiptail)
config/         defaults (*.conf, data only) and per-distribution package mapping
templates/      service, unit and fragment templates ({{VAR}} placeholders)
pki/            PKI configuration (openssl.cnf profiles) — never private keys
ansible/        Ansible inventory, roles, playbooks
saltstack/      Salt states and pillar
tests/          unit (bats), accesstrail (pytest), integration (root, container only), container/
docs/           architecture, networking, monitoring, security, installation, …
examples/       sample configurations
logs/           runtime logs and reports (ignored by Git)
```

## 12. Tests

Tests never modify the host: they run in a disposable Debian 13 container
(`tests/container/Dockerfile`).

```bash
tests/run-in-container.sh -- bats -r tests/unit                       # 60 tests
tests/run-in-container.sh -- python3 -m pytest -q tests/accesstrail   # 28 tests
tests/run-in-container.sh --root -- bats tests/integration             # 7 tests (root inside the container, real sshd)
shellcheck -x bin/*.sh src/*/*.sh modules/*/module.sh
```

## 13. Documentation

| Document | Content |
|---|---|
| [docs/architecture/architecture-overview.md](docs/architecture/architecture-overview.md) | goals, architectures A–E, ADR-001…011, developer contract |
| [docs/architecture/network-flows.md](docs/architecture/network-flows.md) | flow matrix, sequence diagrams, Netfilter hooks |
| [docs/architecture/trust-boundaries.md](docs/architecture/trust-boundaries.md) | zones and boundaries |
| [docs/architecture/threat-model.md](docs/architecture/threat-model.md) | assets, adversaries, STRIDE |
| [docs/networking/udp-encapsulation.md](docs/networking/udp-encapsulation.md) | WireGuard over TLS options and limits |
| [docs/monitoring/access-traceability.md](docs/monitoring/access-traceability.md) | traceability, GeoIP, alerts, map, privacy |
| [PROGRESS.md](PROGRESS.md) | phase-by-phase status |

License: to be defined (Phase 10).
