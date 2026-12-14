# OpenSSH hardening (openssh module)

**Status:** Implemented · unit tested · integration tested against a real `sshd`
(OpenSSH 10.0, Debian 13 container, without systemd). The systemd paths (`systemctl
reload`, `systemd-run` timer) are implemented but **not integration tested**.

## 1. What the module changes

| File | Mode | Content |
|---|---|---|
| `/etc/ssh/sshd_config.d/10-svs.conf` | 0644 | the whole policy (single drop-in) |
| `/etc/ssh/svs/user_ca.pub` | 0644 | SSH user CA (from `$SVS_STATE/ssh-ca`) |
| `/etc/ssh/svs/revoked_keys.krl` | 0644 | KRL (revoked serials and keys) |
| `/etc/ssh/ssh_host_ed25519_key-cert.pub` | 0644 | host certificate signed by the host CA |
| `/etc/systemd/system/<ssh unit>.service.d/10-svs.conf` | 0644 | systemd only: `Restart=on-failure` (sshd binds to the VPN address, which can appear after sshd starts) |

`/etc/ssh/sshd_config` is **never edited silently**. When it lacks
`Include /etc/ssh/sshd_config.d/*.conf`, the preflight fails. The operator can add the
line themselves, or set `SSH_ADD_INCLUDE=yes`. In that case the line is added at the top
of the file, after a backup and under the same critical confirmation and rollback as the
rest. OpenSSH < 8.2 has no `Include` and is refused.

sshd keeps the **first** value it reads for most keywords. The `10-` prefix makes the
policy win over later drop-ins such as `50-cloud-init.conf`. An *earlier* drop-in
(`00-*.conf`, `05-*.conf`) would win, so the effective configuration is always checked
with `sshd -T` (see §3).

## 2. Policy (config/ssh.conf)

| Setting | Default | Notes |
|---|---|---|
| `ListenAddress` | VPN server address (`SSH_LISTEN=vpn`: 10.99.0.1 for OpenVPN, the `WG_ADDRESS4` host address for WireGuard) | `any` is refused unless `SVS_ALLOW_PUBLIC_SSH=1`. `SSH_EXTRA_LISTEN` adds one break-glass management address |
| Authentication | `AuthenticationMethods publickey`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no` (`ChallengeResponseAuthentication` before 8.7) | `SSH_PASSWORD_AUTH=yes` is refused |
| `PermitRootLogin` | `no` | `prohibit-password` allowed; `yes` refused |
| `AllowGroups` | `svs-admins` | the preflight refuses an empty group and an operator (`$SUDO_USER`) who is not a member |
| `TrustedUserCAKeys`, `RevokedKeys` | `/etc/ssh/svs/...` | certificates from the framework's SSH CA; KRL consulted at every authentication |
| `HostCertificate` | ed25519 host key, principals = FQDN, short name, listen address, `SSH_HOST_PRINCIPALS` | reissued when missing, when it no longer matches the key, when a principal is missing, or less than 30 days before expiry |
| `AuthorizedKeysFile` | unchanged | `SSH_DISABLE_AUTHORIZED_KEYS=yes` → `none` (certificates only), once certificates work for everyone |
| `LogLevel` | `VERBOSE` | logs the certificate key ID (`user@host`) and serial, used by the access trail |
| Limits | `MaxAuthTries 3`, `MaxSessions 4`, `LoginGraceTime 30`, `ClientAliveInterval 300`, `ClientAliveCountMax 2` | |
| Forwarding | TCP, agent, stream-local, X11, tunnel: `no`; `GatewayPorts no`; `PermitUserEnvironment no` | |
| `KexAlgorithms` | `mlkem768x25519-sha256`, `sntrup761x25519-sha512(@openssh.com)`, `curve25519-sha256(@libssh.org)` | post-quantum hybrids first; every list is filtered against `ssh -Q` of the installed OpenSSH, so an older version gets only what it supports |
| `Ciphers` / `MACs` | chacha20-poly1305, AES-GCM / ETM SHA-2 only | |
| `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` | Ed25519, ECDSA, RSA-SHA2 (and their certificate forms, security keys) | `ssh-rsa` (SHA-1) is excluded |

## 3. Anti-lockout procedure

Every change, including the first installation, follows these steps:

1. **Preflight.** Checks that sshd is present, OpenSSH ≥ 8.2, the `Include` line exists,
   the current configuration is valid (`sshd -t`), and the listen address is configured
   on an interface (the VPN is up). It also checks that `AllowGroups` has members and
   contains the operator, that the SSH CA exists, and SELinux port labelling when
   `SSH_PORT` ≠ 22. Nothing is changed when the preflight fails.
2. **Validation in a copy of the real tree.** The main configuration is copied with its
   `Include` redirected to a copy of `sshd_config.d`, in which the candidate replaces
   `10-svs.conf`. The copy must pass `sshd -t`. Then `sshd -T -C user=…,addr=…` must
   report the expected **effective** values: no password, no keyboard-interactive,
   VERBOSE, no forwarding, `AllowGroups`, CA and KRL. This catches another file winning
   over the drop-in.
3. **Diff, then critical confirmation.** The operator types the operation ID; when run
   non-interactively, `SVS_ASSUME_YES=1` and `SVS_CONFIRM_CRITICAL=<op id>` are required.
4. **Snapshot** of every file that will be touched, in
   `$SVS_STATE/openssh/pending-<op>/`. Files that did not exist are recorded as such, so a
   rollback removes them.
5. **Rollback timer, armed before any change.** With systemd it is a
   `systemd-run --on-active=<timeout+30s>` transient timer. Otherwise it is a process
   detached with `setsid` (`modules/openssh/rollback.sh`). Either way it survives the
   death of the installer or of the operator's session.
6. **Apply and reload.** `systemctl reload` or `SIGHUP`, never a restart. sshd re-executes
   itself and **existing sessions are kept**.
7. **Self-test through a NEW connection.**
   * `probe` (default when `SSH_SELFTEST_USER` or `$SUDO_USER` is known): the framework
     signs an ephemeral Ed25519 key with a **5-minute** certificate for that account.
     It connects to the listen address and checks the host certificate. The probe
     identity is revoked in the KRL right after use.
   * `confirm-file`: the operator opens a **new** SSH session from another terminal
     and runs `sudo touch <pending>/confirm` within `SSH_SELFTEST_TIMEOUT` (default 60 s).
8. **Commit or roll back.** On success the change is committed (under a `flock` shared
   with the timer) and the timer is disarmed. On failure the snapshot is restored and
   sshd reloaded at once. If the installer dies, the timer restores everything after
   timeout + 30 s.

Exit codes: 0 committed; 66 preflight refused; 67 candidate rejected; 70 rolled back;
71 not confirmed.

Manual rollback of any operation: `bash modules/openssh/rollback.sh
$SVS_STATE/openssh/pending-<op> 0` (it refuses an operation that was committed). Every
replaced file is also in `$SVS_BACKUP_DIR/<op>/files/` (generic `bk_rollback`).

### What the integration test proves (tests/integration/test_openssh_antilockout.bats)

1. A good configuration is applied, probed with a short-lived certificate and committed.
   sshd then listens only on `127.0.0.1:2222` and the effective values (`sshd -T`) match.
   The host certificate is in place and a second run is idempotent.
2. `AllowGroups` set to a group that does not contain the operator passes `sshd -t` and
   `sshd -T` but locks the operator out. The probe fails, the change is rolled back
   immediately (exit 70), the drop-in is byte-identical to the previous one, and an SSH
   session opened **before** the change keeps producing output.
3. The installer is killed (`kill -9`) while it waits for a confirmation. The detached
   timer restores the previous configuration about 40 s later and new logins work.
4. A confirmation file written after a successful new login commits the change.
5. `openssh_reload_krl`: after `sshca_revoke`, the KRL is deployed and the next login
   with the revoked certificate is refused.
6. A missing `Include` or an empty `AllowGroups` stops the operation before any change.

## 4. KRL propagation

`configure.sh --revoke-client NAME` calls `openssh_reload_krl`. The hook copies
`$SVS_STATE/ssh-ca/krl` to `/etc/ssh/svs/revoked_keys.krl` and checks the copy. sshd reads
the KRL at every authentication, so no reload is needed. Sessions that are already
established are **not** closed by a revocation: lock the account
(`users_lock`, which kills the sessions) when that matters.

## 5. Operations

* Status: `configure.sh --status` (unit state, drop-in presence).
* Post-check: `sshd -t`, the effective configuration, the post-quantum key exchange, the
  listener on `LISTEN:PORT` and not on all addresses, the host certificate, and the KRL
  being current.
* Uninstall: removes the drop-in only (CA, KRL and host certificate are kept), with the
  same snapshot/reload/restore logic if sshd refuses the result.

## 6. Limitations

* systemd reload and timer paths are not integration tested (the test container has no
  systemd); OpenRC, runit and s6 use the `SIGHUP` + detached-timer path.
* The probe needs an account in `AllowGroups` that the CA can sign for. Without one, the
  confirm-file mode requires an interactive operator (refused non-interactively unless
  `SVS_SSH_CONFIRM_FILE_NONINTERACTIVE=1`, which is meant for tests).
* Each probe adds one revoked key to the KRL (a few dozen bytes).
