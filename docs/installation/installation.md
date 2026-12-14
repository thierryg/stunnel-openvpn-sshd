# Installation guide

This guide covers a local installation on the managed host. For fleet deployment see
[Ansible](../ansible/README.md) and [SaltStack](../saltstack/README.md); both call the same CLIs.
Supported distributions: [supported-distributions.md](supported-distributions.md).

## 1. Choose an architecture

| Need | Architecture | Command |
|---|---|---|
| Clients behind proxies/firewalls that only allow TCP 443 | **A** — OpenVPN (TCP, localhost) inside stunnel mutual TLS | `--vpn openvpn --enable-stunnel` |
| Same, with WireGuard (experimental) | **B** — WireGuard → udp2tcp → stunnel → tcp2udp | `--vpn wireguard --enable-stunnel --allow-experimental` |
| UDP allowed, best performance | **C** — WireGuard native | `--vpn wireguard` |
| UDP allowed, X.509 identities | **D** — OpenVPN native UDP | `--vpn openvpn` |
| No VPN; SSH only from management networks | **E** | `--vpn none` |

In every architecture SSH listens on the VPN/management addresses only and accepts
certificates from the framework's SSH CA; it is never exposed to the Internet by default.

## 2. Prerequisites

- root (or sudo) on the host, a console or out-of-band access for the first SSH change;
- Bash ≥ 4.4, coreutils, `awk`, `sed`, `diff`, `iproute2`, OpenSSL, Python ≥ 3.8 (`sqlite3`);
- outbound access to the distribution repositories (service packages are installed by the
  framework after confirmation, names mapped in `config/distributions.conf`);
- Enterprise Linux: EPEL for OpenVPN and age (`dnf install epel-release`);
- Architecture B: the adapters built with `third_party/udp-over-tcp/build.sh` (Docker needed
  on the build machine) and installed to `/usr/local/bin` with matching SHA-256.

## 3. Step by step

```bash
git clone git@github.com:thierryg/stunnel-openvpn-sshd.git && cd stunnel-openvpn-sshd

# 1. read-only inspection: distribution, init, firewall manager, listeners, conflicts
./bin/status.sh --system

# 2. site configuration (optional): a file in /etc/stunnel-vpn-ssh/ with the same name as
#    a file of config/ overrides its keys (KEY=value, parsed, never sourced)
sudo install -d -m 0750 /etc/stunnel-vpn-ssh
sudoedit /etc/stunnel-vpn-ssh/firewall.conf  # e.g. FW_MANAGEMENT_CIDRS=192.0.2.0/24 (break-glass SSH)
sudoedit /etc/stunnel-vpn-ssh/defaults.conf  # e.g. PUBLIC_ADDRESS=vpn.example.com

# 3. plan: shows every module, file diff and package, changes nothing
sudo ./bin/install.sh --mode server --vpn openvpn --enable-stunnel \
     --public-address vpn.example.com --firewall-profile standard --plan

# 4. dry run: executes all checks and renders all files, changes nothing
sudo ./bin/install.sh --mode server --vpn openvpn --enable-stunnel \
     --public-address vpn.example.com --dry-run

# 5. apply (interactive confirmations; keep your current SSH session open)
sudo ./bin/install.sh --mode server --vpn openvpn --enable-stunnel --public-address vpn.example.com

# 6. verify
./bin/healthcheck.sh --all
sudo ./bin/audit.sh --full
```

Module order: `security → certificates → openvpn|wireguard → stunnel → users → openssh →
firewall → accesstrail`. Every module follows *preflight → plan → confirmation → backup →
apply → post-checks → report*. If a module fails, every file changed by the operation is
restored (journal `/var/backups/stunnel-vpn-ssh/<op-id>/`) unless `--no-rollback` is given.

### Critical steps

The OpenSSH and firewall modules can cut your access. They:

1. validate (`sshd -t`, `sshd -T`, firewall syntax check) before applying;
2. keep the current session; apply; ask you to open a **new** connection;
3. roll back automatically if the confirmation does not arrive in time.

They require the operation id to be typed, even with `--yes`. Non-interactive:

```bash
export SVS_OP_ID=$(date -u +%Y%m%dT%H%M%SZ)-install
export SVS_CONFIRM_CRITICAL=$SVS_OP_ID
sudo -E ./bin/install.sh --mode server --vpn wireguard --public-address 203.0.113.10 --yes
```

## 4. Clients

```bash
# on the server
sudo ./bin/configure.sh --create-client alice --csr /tmp/alice.csr       # or --vpn wireguard --wg-pubkey …
sudo ./bin/configure.sh --export-client alice --out /root/export/alice   # 0600 files
# transfer the bundle through a protected channel, then on the client
sudo ./bin/install.sh --mode client --vpn openvpn --enable-stunnel --profile /path/to/alice
```

## 5. Where things go

| Path | Content | Mode |
|---|---|---|
| `/etc/stunnel-vpn-ssh/` | site configuration (overrides `config/*.conf`) | 0750 |
| `/var/lib/stunnel-vpn-ssh/` | PKI, SSH CA, WireGuard keys, access database, installed-modules state | 0700 |
| `/var/backups/stunnel-vpn-ssh/<op-id>/` | backup of every changed file + journal | 0700 |
| `/var/backups/stunnel-vpn-ssh/archives/` | encrypted backups (`backup.sh`) | 0700 |
| `/var/spool/stunnel-vpn-ssh/access/` | OpenVPN connect/disconnect hook drop box | 1730 |
| `<checkout>/logs/` | `svs.log` (logfmt, secrets redacted), reports | 0700 |

## 6. Rollback, backup, uninstall

```bash
sudo ./bin/restore.sh --list-operations
sudo ./bin/restore.sh --rollback <op-id> [--dry-run]
sudo ./bin/backup.sh --encrypted --recipient age1...
sudo ./bin/restore.sh --file /var/backups/stunnel-vpn-ssh/archives/svs-backup-…tar.age --identity ~/age.key --dry-run
sudo ./bin/uninstall.sh --dry-run          # reverse order; PKI, access database, backups kept
```

## 7. Interactive menus

`sudo ./ui/main-menu.sh` (dialog, whiptail, or a plain-text fallback). The menus only call
the CLIs above, so confirmations, logging and rollback are identical.
