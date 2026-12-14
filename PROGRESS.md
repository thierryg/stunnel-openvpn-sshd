# Progress — STUNNEL-VPN-SSH

Status levels: **Implemented** (code exists) → **Syntax validated** (shellcheck, linters, the
real tool's checker) → **Integration tested** (disposable containers) → **Production validated**
(real host — none yet).

| Phase | Area | Status | Evidence |
|---|---|---|---|
| 1 | Architecture, ADR-001…011, network flows, trust boundaries, threat model, UDP encapsulation study | Done | `docs/architecture/`, `docs/networking/` |
| 2 | Core: bootstrap, logging + redaction, validation, config (never sourced), templates, change journal + rollback, confirmations, OS/package/init/firewall detection, inspection, installed-module state | Integration tested | `tests/unit` |
| 2 | CLIs: `install.sh`, `configure.sh`, `status.sh`, `healthcheck.sh`, `audit.sh`, `backup.sh`, `restore.sh`, `uninstall.sh`, `access.sh`; dialog/whiptail menus | Integration tested | `test_install_full.bats`, `test_lifecycle_cli.bats` |
| 3 | PKI (two-tier X.509, CSR policy, key-reuse refusal, CRL bundle, daily CRL refresh), SSH CA + KRL, WireGuard identities | Integration tested | `test_pki.bats`, `test_sshca_wg.bats`, `test_sshca_sshd.bats`, `test_certificates_module.bats` |
| — | accesstrail (who / when / where / client, search, alerts, GeoIP map, dashboard) | Integration tested | `tests/accesstrail`, `test_accesstrail_install.bats` |
| 4 | stunnel, OpenVPN (A, D) | Integration tested (real tunnels, live revocation) | `test_arch_a_stunnel_openvpn.bats`, `test_arch_d_openvpn_udp.bats` |
| 4 | WireGuard (C), OpenSSH anti-lockout, users, security | Integration tested (systemd paths: syntax only) | `test_arch_c_wireguard.bats`, `test_openssh_antilockout.bats`, `test_users_lifecycle.bats` |
| 4 | Architecture B — WireGuard over stunnel (Mullvad v0.5.0, reproducible Dockerfile build) | Integration tested, **experimental, disabled by default** | `tests/integration/wireguard-over-stunnel/run.sh` |
| 5 | Firewall: nftables, iptables (nft + legacy), firewalld, UFW; profiles; timed rollback | Integration tested (nftables, iptables); firewalld/UFW with offline tools only | `test_firewall_apply.bats`, `test_firewall_offline.bats` |
| 6 | Full orchestration (`install.sh`, Architecture C, every module) | Integration tested | `test_install_full.bats` |
| 7 | Ansible (12 roles, 12 playbooks) | Lint + syntax; real run for certificates/accesstrail | `tests/iac` |
| 7 | SaltStack (12 states, pillar, gpg secrets) | Rendered and parsed only — **never executed** | `tests/iac/salt_render.py` |
| 8 | Distribution matrix: detection + package mapping in 14 official images | Done (full install on Debian 13 only) | `tests/distributions/matrix.md` |
| 9–10 | Docs, Makefile, SECURITY.md, CHANGELOG, LICENSE (MIT), CI | Done | `docs/`, root files, `.github/workflows/ci.yml` |

## Final regression (2026-12-14, containers)

| Suite | Result |
|---|---|
| shellcheck (every shell script), Python syntax | clean |
| Unit tests (bats) | 138/138 |
| Access engine (pytest) | 29/29 |
| Integration (bats, root, `--netns`) | 67/67, 0 skipped |
| IaC (yamllint, ansible-lint, syntax, real Ansible run, Salt render) | yamllint + ansible-lint (production, 0 failure) + syntax 12/12 + Salt render (43 files) + real Ansible run 9/9 |
| Architecture B end to end | 12/12 |
| Distribution matrix | 14/14 images as expected |

## Known gaps

- systemd unit paths (reload, timers, `systemd-run` rollback) not integration tested
  (containers without systemd); firewalld/UFW not tested as running daemons.
- Full installation tested on Debian 13 only; Architecture E not integration tested.
- SaltStack never executed; Ansible roles other than certificates/accesstrail not run.
- Architecture B performance under packet loss not characterized.
- No production validation.
