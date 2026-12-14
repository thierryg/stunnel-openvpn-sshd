# users module — design notes

Implementation: `modules/users/module.sh`; operator documentation: `docs/administration/users.md`.

- Administrative accounts are members of `svs-admins` (`USERS_ADMIN_GROUP`), the only group
  in the sshd `AllowGroups`. The openssh module refuses to apply when this group is empty or
  does not contain the operator (anti-lockout).
- Certificate-only accounts get the password field `*` (`useradd -p '*'`), **not** `!`:
  OpenSSH refuses "locked" accounts (`!` prefix) when PAM is not used, even with a valid
  certificate ("User x not allowed because account is locked" — reproduced in
  `tests/integration/test_sshca_sshd.bats`).
- Lock = `usermod -L` (prefix `!`) **and** `chage -E 0` (expiry, effective with PAM too), then
  — after confirmation — SIGKILL of every process of the user (retried; zombies ignored).
  Locking does not revoke: the post-check warns while certificates/peers are still valid.
- Deletion only after revocation: `_users_active_credentials` lists valid X.509 serials
  (index `V`, not expired), SSH certificates not in the KRL and not expired, and registered
  WireGuard peers; any line → refusal (exit 66). Then critical confirmation, lock, kill,
  home archive (age when recipients are configured, else tar.gz 0600 + warning; archive
  failure aborts the deletion), `userdel -r`.
- Identity records (PKI index, `issued.tsv`, KRL, `wireguard/revoked/`) and access records
  are kept after deletion.
- Protected: `root`, UID < `USERS_MIN_UID` (≥ 1000 enforced), UID 65534.
