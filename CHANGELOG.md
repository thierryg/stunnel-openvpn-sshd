# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning: [SemVer](https://semver.org/).

## [Unreleased] — 0.1.0-dev

### Added
- Core framework: strict Bash, logfmt logging with secret redaction, configuration
  precedence (repository < `/etc/stunnel-vpn-ssh` < environment), journaled file changes,
  rollback per operation, post-checks and reports, distribution/init/firewall detection.
- X.509 PKI (offline-capable root, issuing CA, profiles, CRL chain, key-reuse registry),
  SSH user/host CA with KRL, WireGuard identity registry.
- Client lifecycle: create, export, revoke (all credentials), list.
- Modules: certificates, firewall (nftables, iptables, firewalld, UFW with timed rollback),
  stunnel, OpenVPN, WireGuard, OpenSSH (anti-lockout), users, security (host hardening),
  accesstrail (GeoIP access traceability, search, alerts, map).
- CLIs: `install.sh`, `configure.sh`, `status.sh`, `healthcheck.sh`, `audit.sh`,
  `backup.sh` (age/GnuPG), `restore.sh`, `uninstall.sh`, `access.sh`; dialog/whiptail menus.
- Ansible roles/playbooks and SaltStack states wrapping the framework CLI.
- Tests: bats unit tests, pytest for the access engine, root integration tests in
  containers, distribution matrix, IaC lint/render tests.
- Documentation: architecture, ADRs, threat model, networking, PKI, administration,
  installation, troubleshooting, testing.

### Security
- Architecture B (WireGuard over stunnel through Mullvad `udp-over-tcp`) is experimental and
  disabled by default.
