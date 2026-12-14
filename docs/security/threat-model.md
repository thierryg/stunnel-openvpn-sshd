# Threat model — attack scenarios and their tests

System-level model (assets, adversaries A1–A6, STRIDE): [architecture/threat-model.md](../architecture/threat-model.md).
This page maps concrete attack scenarios to the control that stops them and to the test that
proves it. Status vocabulary: *Implemented* · *Syntax validated* · *Integration tested* (in
containers) · *Production validated* (none yet).

## Network entry point (A1, A2)

| Scenario | Control | Evidence | Status |
|---|---|---|---|
| Connect to the TLS entry point without a client certificate | stunnel `verify`/`requireCert` | `test_arch_a_stunnel_openvpn.bats`, `wireguard-over-stunnel/run.sh` | Integration tested |
| Downgrade to TLS 1.0/1.1 | `sslVersionMin = TLSv1.2`, TLS 1.3 negotiated | `test_arch_a_stunnel_openvpn.bats`, `run.sh` (TLS 1.3 seen) | Integration tested |
| Reach OpenVPN directly, bypassing stunnel (Architecture A) | OpenVPN bound to 127.0.0.1 | `test_arch_a_stunnel_openvpn.bats` (loopback only) | Integration tested |
| Reach WireGuard UDP directly in Architecture B | firewall accepts TCP 443 only; WireGuard on loopback | `run.sh`: 0 UDP packets on the wire | Integration tested |
| Reach SSH from the Internet | sshd bound to the VPN address; nftables default drop; SSH filtered from non-VPN sources (netns probe) | `test_install_full.bats`, `test_firewall_apply.bats` | Integration tested |
| Silent fallback to an unprotected transport when an adapter dies | no fallback path: `tcp2udp` down → tunnel down | `run.sh` | Integration tested |
| Brute force on SSH | no password authentication (verified with `sshd -T`); access trail `bruteforce` alert; optional fail2ban jail | `test_openssh.bats`, `test_install_full.bats`, `tests/accesstrail/test_flow.py`, `test_security.bats` | Integration tested (fail2ban: syntax validated) |

## Stolen or revoked credentials (A3)

| Scenario | Control | Evidence | Status |
|---|---|---|---|
| Revoked X.509 client reconnects through stunnel | CRL bundle + `crl_check_all`, `stunnel_reload_crl` (reload, same PID) | `test_arch_a_stunnel_openvpn.bats`, `run.sh`, `test_pki.bats` | Integration tested |
| Revoked client keeps its current OpenVPN session | `openvpn_kill_client` (`client-kill … HALT`) | `test_arch_a_stunnel_openvpn.bats`, `test_arch_d_openvpn_udp.bats` | Integration tested |
| Revoked WireGuard peer keeps sending traffic | peer removed live from `wg0`; public key cannot be re-registered | `test_arch_c_wireguard.bats`, `test_install_full.bats` | Integration tested |
| Revoked SSH certificate used again | KRL (serial + key), `openssh_reload_krl` | `test_sshca_sshd.bats`, `test_openssh_antilockout.bats` | Integration tested |
| Established SSH session of a revoked user stays open | `users_lock` kills sessions (revocation alone does not) | `test_users_lifecycle.bats` | Integration tested |
| "Revocation" by deleting the certificate file | deletion is never treated as revocation; only the CRL/KRL/peer removal count | `test_pki.bats` | Integration tested |
| CRL expires → everyone locked out, or revocations silently stop applying | daily scheduled refresh; health/audit warn 7 days before | `test_certificates_module.bats` | Integration tested |
| Revoked client attempt goes unnoticed | access trail records the refused attempt with reason "certificate revoked" and the CN; `revoked-credential` alert | `test_flow.py`, `test_arch_a_stunnel_openvpn.bats` | Integration tested |

## Issuance abuse (A4, A5)

| Scenario | Control | Evidence | Status |
|---|---|---|---|
| CSR requests `CA:TRUE`, extra SANs or another subject | `copy_extensions = none`, forced subject, profiles | `test_pki.bats` | Integration tested |
| Weak key in a CSR (RSA-2048, unknown curve) | key policy | `test_pki.bats` | Integration tested |
| Same public key certified twice / server key reused as client key | SPKI registry | `test_pki.bats` | Integration tested |
| Two active certificates for one name | active-serial check (CN found wherever the CA policy puts it) | `test_pki.bats` | Integration tested |
| Path injection through identity names | strict name validation | `test_validation.bats`, `test_pki.bats` | Integration tested |

## Administrator lockout and unsafe changes

| Scenario | Control | Evidence | Status |
|---|---|---|---|
| sshd configuration that passes `sshd -t` but locks the operator out | probe login from a new connection; immediate rollback (exit 70) | `test_openssh_antilockout.bats` | Integration tested |
| Installer killed during the SSH change | detached rollback timer restores the previous configuration | `test_openssh_antilockout.bats` (`kill -9`) | Integration tested (non-systemd path) |
| Firewall change cuts the session | timed rollback unless confirmed from a new session; current SSH session checked first | `test_firewall_apply.bats` | Integration tested (nftables, iptables); firewalld/UFW: offline tools only |
| SSH hardening with nobody allowed to log in | `--admin` required; preflight refuses an empty `AllowGroups` | `test_install_full.bats`, `test_openssh_antilockout.bats` ("refusals") | Integration tested |
| Two firewall managers modified at once | single manager; forcing another needs the critical confirmation | `test_firewall_render.bats` | Integration tested |
| A failing module leaves a half-configured host | journal per operation, automatic rollback (exit 70) | full-chain run (accesstrail failure rolled back 6 modules), `test_files_journal.bats` | Integration tested |
| `--yes` in automation silently approves SSH/firewall changes | critical steps require `SVS_CONFIRM_CRITICAL=<op-id>` | `test_config_confirm.bats`, `test_ansible.bats` | Integration tested |

## Secrets (information disclosure)

| Scenario | Control | Evidence | Status |
|---|---|---|---|
| Private keys printed in a dry-run diff | secret files summarized, never diffed | `test_files_journal.bats` | Integration tested |
| Private keys in logs | redaction; tests grep logs for `PRIVATE KEY` | `test_logging.bats`, `test_pki.bats` | Integration tested |
| Backup readable by an attacker | age encryption, 0600, no plaintext without acknowledgement | `test_lifecycle_cli.bats` | Integration tested |
| Tampered or malicious backup restored | archive checksum, MANIFEST hashes, refusal of absolute/traversal paths | `test_lifecycle_cli.bats` | Integration tested |
| Secrets committed to Git | `.gitignore`, state outside the checkout (post-check), `audit.sh` | `test_certificates_module.bats`, `audit.sh` | Implemented |
| Secrets in IaC inventories | Ansible Vault / Salt gpg renderer; secret scan of 144 files | `tests/iac/salt_render.py`, ansible-lint | Syntax validated (Salt), Integration tested (Ansible) |
| Injection through access-trail data (map, CSV, journal) | escaping, CSP + SRI, formula neutralization, forged journal records ignored | `test_flow.py` | Integration tested |

## Supply chain (A6)

| Scenario | Control | Evidence | Status |
|---|---|---|---|
| Wrong or tampered UDP adapter | built from the pinned Mullvad commit (Dockerfile), Cargo.lock hash, binary SHA-256 checked by the wireguard module gate | `third_party/udp-over-tcp/build.sh` (bit-for-bit identical rebuild), `test_wireguard.bats` | Integration tested |
| Look-alike package (crates.io `udp-over-tcp` is not Mullvad's) | source pinned to the GitHub repository | [udp-encapsulation.md](../networking/udp-encapsulation.md#supply-chain) | Documented |
| Third-party JavaScript on the access map | Leaflet with SRI hashes, offline mode | `test_flow.py` | Integration tested |

## Known residual risks

- systemd-specific paths (unit reloads, `systemd-run` rollback timer) are not integration tested
  (containers without systemd); firewalld and UFW were not tested as running daemons.
- Architecture B: TCP-over-TCP behaviour under packet loss is not characterized; the mode
  stays experimental.
- Client-declared information (OS, hostname) and geolocation are untrusted/approximate.
- A compromised root account on the server defeats every control (non-goal).
