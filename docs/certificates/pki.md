# Identities: X.509 PKI, SSH CA, WireGuard peers

Implementation: `modules/certificates/{pki,sshca,wgid,module}.sh`. Design decisions:
ADR-003 to ADR-005 in [architecture-overview.md](../architecture/architecture-overview.md).
Everything lives under `$SVS_STATE` (`/var/lib/stunnel-vpn-ssh`, mode 0700), never in Git.

## 1. Three kinds of credential

| Credential | Used by | Authority | Revocation mechanism |
|---|---|---|---|
| X.509 certificate (ECDSA P-256) | stunnel mutual TLS, OpenVPN | two-tier PKI (`openssl ca`) | CRL bundle (issuing + root), `crl_check_all` |
| SSH user certificate (ed25519 CA) | OpenSSH login | SSH user CA | KRL (`RevokedKeys`), serial + key |
| WireGuard peer key (Curve25519) + PSK | WireGuard | none (static peer list) | peer removed from the live interface and config; keys shredded |

WireGuard peer keys are **not certificates**: there is no issuer, no expiry and no CRL;
"revocation" means removing the peer from the server.

## 2. X.509 PKI layout

```
/var/lib/stunnel-vpn-ssh/pki/
├── root/        ca.crt, private/ca.key (P-384, pathlen:1; can be taken offline), crl.pem, index.txt
├── issuing/     ca.crt, private/ca.key (P-384, pathlen:0), crl.pem, index.txt, serial, openssl.cnf
├── ca-chain.pem          issuing + root certificates (distributed to peers)
├── crl-bundle.pem        issuing CRL + root CRL (stunnel CRLfile, OpenVPN crl-verify)
├── pubkeys.sha256        SPKI hash registry — a public key is certified only once
└── issued/<name>/        cert.pem, key.pem (0600, only if generated here), chain.pem, profile
```

| Profile | Extended key usage | Subject / SAN | Default validity |
|---|---|---|---|
| `stunnel_server`, `openvpn_server` | serverAuth | CN = name, SAN from `SVS_SAN` (`DNS:…,IP:…`, mandatory) | `PKI_SERVER_DAYS` = 397 |
| `stunnel_client`, `openvpn_client` | clientAuth | CN = name, no SAN | `PKI_CLIENT_DAYS` = 365 |

Hardening applied at issuance:

- the subject is forced (`-subj`) and **requested extensions are ignored** (`copy_extensions = none`):
  a CSR asking for `CA:TRUE`, extra SANs or another CN cannot obtain them;
- random 159-bit serials (`-rand_serial`); one active certificate per name;
- CSR checks: signature valid, EC P-256/384/521 or RSA ≥ `PKI_CSR_MIN_RSA_BITS` (3072);
- the SPKI registry rejects any public key already certified (including the server key:
  a server key can never become a client key);
- private keys are created with umask 077 and never logged (asserted by tests).

## 3. Lifecycle commands

```bash
bin/configure.sh --module certificates            # create root + issuing CA, SSH CAs, WireGuard server keys
bin/configure.sh --create-client alice --csr /tmp/alice.csr          # recommended: key stays on the device
bin/configure.sh --create-client alice                               # key generated on the server (0600)
bin/configure.sh --create-client alice --vpn wireguard --wg-pubkey "<base64>"
bin/configure.sh --create-client alice --vpn none --ssh-pubkey /tmp/id_ed25519.pub \
    --principals alice --validity +8h --client-host ws-42 --source-address 10.99.0.0/24
bin/configure.sh --export-client alice --out /root/export/alice      # bundle, files 0600
bin/configure.sh --revoke-client alice --reason keyCompromise        # ALL credentials of alice
bin/configure.sh --list-certificates
bin/configure.sh --refresh-crl                                       # cron/timer: before PKI_CRL_DAYS
```

`--revoke-client` performs, in order: X.509 revocation and CRL regeneration →
`stunnel_reload_crl` → `openvpn_kill_client` (live sessions dropped) → SSH KRL update →
`openssh_reload_krl` → WireGuard peer removal (`wireguard_remove_peer`). If a service
module is not installed, the step is reported as `[WARN] … not applied to running services`
instead of being silently skipped.

**Deleting a certificate file is not revocation**: an already issued certificate remains
valid until it appears on the CRL that the services load.

## 4. CRL operations

- The issuing CRL is valid `PKI_CRL_DAYS` (30). An expired CRL makes stunnel and OpenVPN
  refuse **every** client (fail closed).
- The certificates module therefore schedules a **daily refresh**: systemd timer
  `svs-crl-refresh.timer` (randomized delay 1 h, `Persistent=true`), or `/etc/cron.d/svs-crl-refresh`
  on hosts without systemd. It runs `configure.sh --refresh-crl`, which regenerates the issuing
  CRL and calls the `stunnel_reload_crl` / `openvpn_reload_crl` hooks of installed modules.
  The units reference the framework checkout path: re-run `configure.sh --module certificates`
  if the checkout moves.
- `healthcheck.sh` and `audit.sh` warn `PKI_CRL_WARN_DAYS` (7) days before expiry and fail
  when the schedule is missing.
- The root CRL is valid `PKI_ROOT_CRL_DAYS` (365); regenerating it needs the root key.

## 5. Root key offline

```bash
# after initialization, move the root key to offline media (argument: a directory)
sudo bash -c 'export SVS_ROOT=$PWD; source src/core/bootstrap.sh; source modules/certificates/module.sh; pki_root_offline /media/usb/svs-root'
# → regenerates both CRLs first, copies and verifies root-ca.key, then shreds the online copy
```

While offline, client issuance and revocation keep working (issuing CA). Regenerating the
root CRL or re-issuing the intermediate requires bringing the key back temporarily.

## 6. SSH certificate authority

- User CA and host CA, ed25519, under `$SVS_STATE/ssh-ca/`.
- User certificates: key ID `name@client-host`, unique serial, `clear` + `permit-pty`
  (no forwarding, no agent, no X11), optional `source-address`, validity `+8h` style.
- Host certificates let clients trust servers through `@cert-authority` instead of TOFU.
- Revocation: KRL with serial **and** key; `ssh-keygen -Q -f krl key` verifies it.
  Tested against a real `sshd` (`tests/integration/test_sshca_sshd.bats`).
- Accounts used only with certificates must have `*` (not `!`) as password hash: OpenSSH
  refuses locked (`!`) accounts even for certificate logins.

## 7. WireGuard identities

- Server key pair under `$SVS_STATE/wireguard/server/{private,public}.key`.
- Peers: `peers/<name>.{pub,addr,psk}`, addresses allocated from `.2` in `WG_NETWORK4`.
- Prefer `--wg-pubkey`: the private key is generated on the client device.
- Revocation removes the peer from the live interface and configuration, shreds the PSK
  (and the private key if it was generated here), and moves the public key and address to
  `revoked/<timestamp>-<name>.*` for audit; a revoked public key cannot be registered again.

## 8. Backup

`bin/backup.sh --encrypted --recipient age1…` includes the whole `$SVS_STATE` (CA keys,
indexes, KRL). Without the index database and serial files, revocation history is lost —
always restore the PKI as a whole.
