# STUNNEL-VPN-SSH — Secure Remote Administration Infrastructure

A modular Bash framework (with an ncurses UI and a non-interactive CLI) that
deploys, hardens, audits and traces a **remote administration entry point**:

```
admin workstation ──TLS 1.2/1.3, mutual TLS (stunnel :443)──▶ OpenVPN (loopback) ──▶ SSH (VPN address only)
                  └──── or WireGuard (UDP) / OpenVPN (UDP) when TLS camouflage is not needed ────┘
```

> **Project status: `0.1.0-dev` — feature complete, integration tested in containers, not production validated.**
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
| PKI | Scheduled CRL refresh (systemd timer or cron) — an expired CRL fails closed | ✅ |
| Services | stunnel (TLS 1.2+/1.3, mutual TLS, CRL reload without restart), OpenVPN (TCP behind stunnel, or UDP; live session kill on revocation), WireGuard (live peer add/remove) | ✅ (real tunnels in containers) |
| Services | OpenSSH hardening via drop-in, `sshd -t`/`-T`, probe login from a new connection, immediate or timed automatic rollback, post-quantum hybrid KEX when available | ✅ (real sshd; systemd path not tested) |
| Services | Unix administrator accounts (`svs-admins`): create, lock (sessions killed), unlock, delete (refused while credentials are valid, home archived with age) | ✅ |
| Services | Host hardening: sysctl, optional fail2ban jail and auditd | ✅ sysctl (container); fail2ban/auditd syntax validated |
| Firewall | nftables / iptables (nft + legacy) / firewalld / UFW backends, own objects only, never flushes foreign rules; profiles minimal → high; timed rollback unless confirmed from a new session; netns reachability probe | ✅ nftables, iptables · 🟡 firewalld/UFW (offline tools only) |
| Ops | `install`, `uninstall`, `healthcheck`, `backup` (age/GnuPG, manifest), `restore` (verified, journaled), `audit` (lynis, ssh-audit, nmap, TLS, OpenSCAP) CLIs; dialog/whiptail menus | ✅ |
| IaC | Ansible (12 roles, 12 playbooks, Vault, check/diff mode, critical-change gates) | ✅ lint + real run for certificates/accesstrail; other roles syntax validated |
| IaC | SaltStack (12 states, pillar, gpg-encrypted secrets, `test=True`) | 🟡 rendered and parsed, **never executed** (no Salt in Debian 13) |
| Audit | shellcheck, bats, pytest, ansible-lint, yamllint, OpenSCAP, lynis, nmap, ssh-audit, TLS scans | ✅ (OpenSCAP: when content is installed) |

## 3. Supported architectures

| Id | Transport | Status |
|---|---|---|
| **A** | Client → **stunnel (TLS, TCP 443)** → OpenVPN `proto tcp-server` on `127.0.0.1:1194` → SSH on the VPN address | ✅ recommended default (end-to-end tunnel test) |
| **B** | WireGuard → `udp2tcp` → stunnel mutual TLS → `tcp2udp` → WireGuard (Mullvad v0.5.0, built from the pinned GitHub commit) | 🧪 experimental, disabled by default — end-to-end test 12/12 ([study](docs/networking/udp-encapsulation.md)) |
| **C** | Native WireGuard (UDP 51820) | ✅ (full `install.sh` chain tested) |
| **D** | Native OpenVPN (UDP 1194) | ✅ (end-to-end tunnel test) |
| **E** | No VPN: SSH restricted to management networks | 🟡 implemented, not integration tested |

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

```bash
# 1. plan (changes nothing), 2. dry run (renders and validates everything, changes nothing)
sudo ./bin/install.sh --mode server --vpn openvpn --enable-stunnel --public-address vpn.example.com \
     --admin alice --admin-ssh-pubkey ~/alice.pub --plan
sudo ./bin/install.sh --mode server --vpn openvpn --enable-stunnel --public-address vpn.example.com \
     --admin alice --admin-ssh-pubkey ~/alice.pub --dry-run
# 3. apply — Architecture A (keep your current SSH session open)
sudo ./bin/install.sh --mode server --vpn openvpn --enable-stunnel --public-address vpn.example.com \
     --admin alice --admin-ssh-pubkey ~/alice.pub
#    the firewall waits for a confirmation from a NEW session (otherwise it rolls back):
sudo ./bin/configure.sh --list-pending-firewall
sudo ./bin/configure.sh --confirm-firewall <op-id>

# other architectures
sudo ./bin/install.sh --mode server --vpn wireguard --public-address 203.0.113.10 --admin alice --admin-ssh-pubkey ~/alice.pub   # C
sudo ./bin/install.sh --mode server --vpn openvpn   --public-address 203.0.113.10 --admin alice --admin-ssh-pubkey ~/alice.pub   # D
sudo ./bin/install.sh --mode server --vpn wireguard --enable-stunnel --allow-experimental ...                                    # B (🧪)

# one module at a time
sudo ./bin/configure.sh --list-modules
sudo ./bin/configure.sh --module openssh --plan
sudo ./bin/configure.sh --module firewall --dry-run

# operations
./bin/healthcheck.sh --all
sudo ./bin/audit.sh --full
sudo ./bin/backup.sh --encrypted --recipient age1...
sudo ./bin/uninstall.sh --dry-run
sudo ./ui/main-menu.sh                                                  # dialog/whiptail menus
```

Module order: certificates → users (+ administrator) → VPN (+ stunnel) → openssh →
firewall → security → accesstrail. A failing module rolls back every file changed by the
operation (exit 70). Full guide: [docs/installation/installation.md](docs/installation/installation.md).

Non-interactive (automation): critical steps (SSH, firewall) need the operation id:

```bash
export SVS_OP_ID=$(date -u +%Y%m%dT%H%M%SZ)-install SVS_CONFIRM_CRITICAL=$SVS_OP_ID
sudo -E ./bin/install.sh ... --yes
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
sudo ./bin/restore.sh --list-operations                     # one journal per operation id
sudo ./bin/restore.sh --rollback <op-id> --dry-run
sudo ./bin/restore.sh --rollback <op-id>                    # SSH/firewall files: critical confirmation
```

Backups of every changed file are also kept as plain copies in
`/var/backups/stunnel-vpn-ssh/<op-id>/files/` (console recovery).

## 6. User and identity management

| Operation | Status |
|---|---|
| Create credentials (X.509, WireGuard, SSH certificate) | ✅ tested |
| Revoke every credential of a user, applied live (stunnel CRL reload, OpenVPN session kill, WireGuard peer removal, SSH KRL reload) | ✅ tested |
| Export a client profile bundle (`.ovpn`, stunnel client files, `wg-*.conf`, all 0600) | ✅ tested |
| List certificates, SSH certificates, WireGuard peers | ✅ |
| Unix accounts (create, lock, unlock, delete) | ✅ tested ([docs/administration/users.md](docs/administration/users.md)) |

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
| Unix account (`svs-admins`) | `users` module | — | lock (sessions killed) + expiry, then deletion |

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
- **Running services:** stunnel reloads the CRL (reload, not restart), OpenVPN reloads it and kills the client's sessions (`client-kill … HALT`), the WireGuard peer is removed from the live interface, sshd reloads the KRL. If a service module is not installed, the report shows an explicit `[WARN] … not applied to running services`.
- **Open SSH sessions** survive a KRL revocation: use `--lock-user` to terminate them.

> Deleting a certificate file is **not** revocation: an issued certificate
> stays valid until it expires unless it is in the CRL/KRL.

The CRL has a limited validity (`PKI_CRL_DAYS`, 30 days) and services fail closed when
it expires: the certificates module schedules a daily `configure.sh --refresh-crl`
(systemd timer, or cron without systemd). The root key can be moved offline with
`pki_root_offline` ([docs/certificates/pki.md](docs/certificates/pki.md)).

### 6.4 Unix accounts: create, lock, delete

```bash
sudo ./bin/configure.sh --create-user alice --ssh-pubkey alice_ed25519.pub --client-host laptop-01
sudo ./bin/configure.sh --lock-user alice      # lock + expire, running sessions killed (confirmation)
sudo ./bin/configure.sh --unlock-user alice
sudo ./bin/configure.sh --revoke-client alice --reason cessationOfOperation
sudo ./bin/configure.sh --delete-user alice    # critical confirmation (operation id)
sudo ./bin/configure.sh --list-users
```

Deletion is **refused while any credential of the user is still valid**: revoke first.
Then the home directory is archived (age-encrypted when recipients are configured) and the
account is removed. Certificates stay in the PKI index as *revoked*, and access records stay
until the retention period ends. Details: [docs/administration/users.md](docs/administration/users.md).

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

✅ lint clean (ansible-lint `production` profile, yamllint), 12/12 playbooks pass
`--syntax-check`, real run in a container for the certificates and accesstrail roles (9/9
tests: check mode changes nothing, idempotence `changed=0`, identities, critical gates).
The other roles call the same `configure.sh` interface but were not run against their modules.
Guide: [docs/ansible/README.md](docs/ansible/README.md).

The roles **wrap the framework CLI**: the same validation, journal, post-checks and rollback
apply whether a host is managed by hand or by Ansible.

```bash
cd ansible
ansible-vault create group_vars/all/vault.yml                                  # secrets never in clear text
ansible-playbook playbooks/site.yml --check --diff                             # review: the framework runs in --dry-run
ansible-playbook playbooks/site.yml -e svs_apply=true                          # apply (explicit opt-in)
ansible-playbook playbooks/ssh.yml -e svs_apply=true -e svs_confirm_critical=true
ansible-playbook playbooks/revoke.yml -e svs_apply=true -e svs_revoke_name=alice -e svs_revoke_reason=keyCompromise
ansible-playbook playbooks/audit.yml                                           # read-only
```

12 roles (common, packages, firewall, pki, stunnel, openvpn, wireguard, openssh, users,
accesstrail, backup, audit) and 12 playbooks (site, server, client, pki, users, revoke,
firewall, ssh, accesstrail, backup, audit, uninstall). Nothing changes without
`svs_apply=true`; SSH and firewall also need `svs_confirm_critical=true`; private keys move
only with `no_log`.

## 9. Infrastructure as Code: SaltStack

🟡 **Rendered and parsed, never executed**: Salt is not packaged in Debian 13, so `salt-call`
has not run. A render harness checks 43 files in 3 scenarios and scans 144 files for secrets.
Guide: [docs/saltstack/README.md](docs/saltstack/README.md).

```bash
salt 'vpn01*' state.apply test=True                                            # review (framework --dry-run)
salt 'vpn01*' state.apply
salt 'vpn01*' state.apply svs.openssh pillar='{"svs": {"confirm_critical": true}}'
salt-call --local state.apply test=True                                        # masterless
```

12 states under `salt/svs/`, pillar with `secrets.sls` encrypted by the `gpg` renderer
(`secrets.sls.example` shows the format). Critical modules without confirmation, invalid
values and unsupported OS families produce explicit failed states.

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

Reporting a vulnerability: see [SECURITY.md](SECURITY.md). Attack scenarios and the tests
that cover them: [docs/security/threat-model.md](docs/security/threat-model.md).

## 11. Repository layout

```
bin/            entry points (status.sh, configure.sh, access.sh, …)
src/            libraries: core, common, logging, validation, package, service, firewall, networking
modules/        stunnel, openvpn, wireguard, openssh, certificates, users, security, accesstrail
ui/             ncurses menus (dialog / whiptail)
config/         defaults (*.conf, data only) and per-distribution package mapping
templates/      service, unit and fragment templates ({{VAR}} placeholders)
pki/            PKI configuration (openssl.cnf profiles) — never private keys
third_party/    udp-over-tcp: pinned MANIFEST, Dockerfile and build.sh (binaries never committed)
ansible/        Ansible inventory, roles, playbooks
saltstack/      Salt states and pillar
tests/          unit (bats), accesstrail (pytest), integration (container only), iac, distributions,
                container/Dockerfile (test image)
.github/        CI workflow (lint + containerized tests)
Makefile        developer entry points (make help)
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
| [docs/security/threat-model.md](docs/security/threat-model.md) | attack scenarios → control → test |
| [docs/security/hardening.md](docs/security/hardening.md), [docs/security/firewall.md](docs/security/firewall.md) | host hardening, firewall safety |
| [docs/networking/tls-encapsulation.md](docs/networking/tls-encapsulation.md), [openvpn.md](docs/networking/openvpn.md), [wireguard.md](docs/networking/wireguard.md), [firewall-profiles.md](docs/networking/firewall-profiles.md) | transports and firewall profiles |
| [docs/certificates/pki.md](docs/certificates/pki.md) | PKI, SSH CA, WireGuard identities, CRL operations |
| [docs/administration/](docs/administration/) | client profiles, SSH, users |
| [docs/installation/installation.md](docs/installation/installation.md), [supported-distributions.md](docs/installation/supported-distributions.md) | installation guide, distribution matrix |
| [docs/troubleshooting/troubleshooting.md](docs/troubleshooting/troubleshooting.md) | exit codes, known problems, lockout recovery |
| [docs/testing/testing.md](docs/testing/testing.md) | test suites, privileges, coverage gaps |
| [docs/ansible/README.md](docs/ansible/README.md), [docs/saltstack/README.md](docs/saltstack/README.md) | IaC |
| [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md) | security policy, changes |
| [PROGRESS.md](PROGRESS.md) | phase-by-phase status and final regression |

License: [MIT](LICENSE). Third-party: Mullvad `udp-over-tcp` (MIT OR Apache-2.0), built from source, not redistributed.
