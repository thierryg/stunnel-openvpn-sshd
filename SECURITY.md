# Security policy

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Use the repository's private
vulnerability reporting (GitHub → *Security* → *Report a vulnerability*). Include the
version (`VERSION`), the distribution, the deployment architecture (A–E) and reproduction steps.
Do not include private keys, certificates of real users or production logs.

## Supported versions

Only the latest commit of `main` is supported while the project is `0.x`.

## Security properties the framework enforces

| Property | Mechanism |
|---|---|
| No silent change of existing configuration | Every write goes through `cfg_install_file`: diff shown, backup, journal per operation, `restore.sh --rollback <op-id>` |
| No SSH lockout | `sshd -t` and `sshd -T` before reload, current session kept, new-connection test, automatic rollback on failure |
| No firewall lockout | Timed rollback (apply → confirm within N seconds or revert), management networks always allowed first, only one firewall manager modified |
| Mutual TLS on the public entry point | stunnel `verify`/`requireCert`, TLS 1.2+ only, CRL chain checked (`crl_check_all`) |
| Real revocation | X.509 CRL (issuing + root), SSH KRL, WireGuard peer removal, OpenVPN session kill. Deleting a file is never treated as revocation |
| No key reuse | Public-key registry: a key can be certified once; server and client keys never shared |
| Secrets outside Git | `.gitignore`, `audit.sh` check, private material under `/var/lib/stunnel-vpn-ssh` (0700) |
| Secrets never logged | Logger redaction, tests assert no `PRIVATE KEY` in logs |
| Non-interactive safety | `--yes` does not cover critical steps (SSH, firewall, rollback of those): the operation id must be supplied in `SVS_CONFIRM_CRITICAL` |
| Encrypted backups | `age` (GnuPG fallback); plaintext needs an explicit acknowledgement flag |
| Experimental modes disabled | WireGuard over stunnel (Architecture B) needs `--allow-experimental` |

## Critical confirmation in automation

```bash
export SVS_OP_ID=$(date -u +%Y%m%dT%H%M%SZ)-change42
export SVS_CONFIRM_CRITICAL=$SVS_OP_ID
bin/configure.sh --module openssh --yes
```

## Out of scope / known limits

- The framework does not protect a host whose root account is already compromised.
- Geolocation in the access trail is approximate; client-declared OS/hostname are untrusted.
- WireGuard does not transmit client OS or hostname.
- Distributions marked *limited* or *unsupported* in `docs/installation/supported-distributions.md`
  are not claimed to work.

See `docs/architecture/threat-model.md` for the full threat model.
