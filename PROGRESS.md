# Progress — STUNNEL-VPN-SSH

Status levels: **Implemented** (code exists) → **Syntax validated** (shellcheck/py_compile/
linters) → **Integration tested** (disposable container) → **Production validated** (real host).

| Phase | Area | Status | Evidence |
|---|---|---|---|
| 1 | Architecture, ADR-001…011, network flows, trust boundaries, threat model, UDP encapsulation study | Done | `docs/architecture/`, `docs/networking/` |
| 2 | Core: bootstrap, logging + redaction, validation, config loader (no `source`), eval-free templates, change journal + rollback, confirmations, OS detection (20 distros, fixtures), package / init / firewall detection, system inspection | Integration tested | `tests/unit` — 42 bats tests |
| 2 | CLIs: `status.sh`, `configure.sh --module`, `access.sh` | Integration tested | `tests/integration` |
| 2 | CLIs: `install.sh`, `uninstall.sh`, `healthcheck.sh`, `backup.sh`, `restore.sh`, `audit.sh`; ncurses UI | Not started | |
| 3 | **PKI**: X.509 two-tier CA (openssl ca), CSR signing, key-reuse refusal, CRL bundle; SSH user/host CA + KRL; WireGuard identities; create/revoke/list via configure.sh | Integration tested (container): real mTLS handshake refused after revocation; real sshd accepts certificate then refuses after KRL | `tests/unit/test_pki.bats`, `test_sshca_wg.bats`, `tests/integration/test_sshca_sshd.bats` |
| — | **accesstrail** (who / when / from where / client host & OS, search, alerts, GeoIP map, live dashboard) | Integration tested (Debian 13 container); not production validated | `tests/accesstrail` — 28 pytest; `tests/integration/test_accesstrail_install.bats` — 5 tests |
| 4 | Modules stunnel, OpenVPN, WireGuard, OpenSSH, users, security | Not started | OpenVPN accesstrail fragments ready in `templates/openvpn/` |
| 5 | Firewall backends and profiles | Detection only | `src/firewall/fw.sh` |
| 6 | Architecture A/C integration in containers | Not started | |
| 7 | Ansible, SaltStack | Not started | |
| 8 | Test matrix across distributions | Unit fixtures only | |
| 9–10 | Remaining docs, Makefile, README, SECURITY.md, CHANGELOG, LICENSE, final audit | Not started | |

## Open decisions

- **Architecture B (WireGuard over TLS)**: experimental and disabled. The crates.io crate
  `udp-over-tcp` turned out to be a different single-peer tool (jonhoo), unsuitable for a
  multi-client server (built, not executed, container removed). Mullvad's `tcp2udp`/`udp2tcp`
  must be built from github.com/mullvad/udp-over-tcp at a pinned tag: needs the owner's approval.

## How to run the tests

```bash
tests/run-in-container.sh -- bats -r tests/unit
tests/run-in-container.sh -- python3 -m pytest -q tests/accesstrail
tests/run-in-container.sh --root -- bats tests/integration    # writes /etc, /var inside the container only
```
