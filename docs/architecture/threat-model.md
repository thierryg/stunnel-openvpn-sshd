# Threat Model (system level)

Method: STRIDE per boundary (see [trust-boundaries.md](trust-boundaries.md)).
Attack-scenario details and their tests are in
[`docs/security/threat-model.md`](../security/threat-model.md).

## Assets

1. Administrative access to the protected servers (root via SSH + sudo).
2. CA private keys (X.509 root/issuing, SSH user/host CAs).
3. VPN private keys (OpenVPN server key, `tls-crypt` key, WireGuard server key).
4. Client credentials on administrator workstations.
5. Audit logs and the change journal (integrity).

## Adversaries

| Id | Adversary                                     | Capabilities                                                       |
|----|-----------------------------------------------|--------------------------------------------------------------------|
| A1 | Internet attacker                             | scanning, DoS, protocol fuzzing, credential stuffing                |
| A2 | On-path network attacker                      | interception, TLS downgrade attempts, injection, traffic analysis  |
| A3 | Holder of a stolen/revoked client credential  | valid-looking certificate or key                                    |
| A4 | Compromised VPN client (malware on a workstation) | full use of that client's VPN access                          |
| A5 | Malicious or careless insider with partial access | access to one layer (e.g. VPN but not SSH)                    |
| A6 | Supply-chain                                  | tampered packages or adapter binaries                              |

## STRIDE summary

| Threat                         | Where   | Mitigation                                                                                      | Residual risk |
|--------------------------------|---------|-------------------------------------------------------------------------------------------------|---------------|
| **S**poofing a client          | B1, B3  | mTLS client certs (stunnel), OpenVPN client certs + tls-crypt, WireGuard static keys, SSH user certs | stolen workstation with unlocked keys → short certificate validity, revocation |
| **S**poofing the server        | B1, B4  | clients pin the issuing CA, `checkHost`, `remote-cert-tls server`, SSH host certificates (`@cert-authority`) | CA compromise |
| **T**ampering in transit        | B1–B3  | AEAD ciphers only (TLS 1.3 suites / AES-GCM / ChaCha20-Poly1305), no compression               | — |
| **T**ampering with config       | host    | change journal, backups, file permission audit, `audit.sh` drift detection                      | root compromise |
| **R**epudiation                 | B4      | logs with op-id, SSH certificate key IDs logged by sshd, centralised logging recommended       | local log deletion by root |
| **I**nformation disclosure      | logs, backups | redaction filter, 0600/0700 permissions, age-encrypted backups, no secrets in argv     | memory scraping by root |
| **D**enial of service           | B1      | rate limits, connection limits, SYN cookies, stunnel `TIMEOUTidle`, OpenVPN `connect-freq`       | volumetric DDoS (upstream mitigation) |
| **E**levation of privilege      | B3, B4  | SSH only via VPN, principals, `AllowGroups`, no root login, no agent/X11 forwarding by default, sudo logging | sudo misconfiguration outside scope |

## Explicit non-goals

* Protection against a fully compromised server root account.
* Volumetric DDoS absorption.
* Anonymity or traffic-analysis resistance (TLS on 443 hides the protocol
  from simple filters, not from a determined observer).
