# Administrative accounts (users module)

**Status:** Implemented · unit tested · integration tested (container: create, certificate
login, lock with session kill, refusal to delete while credentials are valid, revocation,
deletion with an age-encrypted home archive).

## Model

* Administrators are members of `USERS_ADMIN_GROUP` (`svs-admins`), the only group in the
  sshd `AllowGroups`.
* Accounts have **no password**. Their password field is `*`, not `!`, because sshd
  refuses accounts marked locked (`!`) when PAM is not used, even with a valid certificate
  ("User x not allowed because account is locked"). They log in with SSH certificates
  signed by the framework's SSH CA (`users_create --ssh-pubkey`, or
  `--create-client NAME --vpn none --ssh-pubkey FILE`).
* Root, accounts with a UID below `USERS_MIN_UID` (≥ 1000) and `nobody` are **never**
  modified. Names must match `^[a-z_][a-z0-9_-]{0,31}$`.

## Operations

| Function (configure.sh option, see "wiring") | Effect |
|---|---|
| `users_create NAME [--ssh-pubkey FILE]... [--principals P] [--validity V] [--client-host H]` | `useradd -m -s $USERS_SHELL -G svs-admins -p '*'`, home 0750. Signs every given **public** key (private keys are refused). An existing account is only added to the group after confirmation |
| `users_lock NAME` | `usermod -L` + `chage -E 0` (expired: no new login by any method). After confirmation, `pkill -KILL -u NAME`, retried until no live process is left. Warns that the certificates are **still valid** |
| `users_unlock NAME` | after confirmation: `usermod -U`, `chage -E -1` |
| `users_delete NAME` | **refused while any credential is valid** (X.509 certificate not revoked or expired, SSH certificate not in the KRL or expired, WireGuard peer registered). Then critical confirmation, lock, kill, home archive, `userdel -r` |
| `users_list` | members of the group: UID, status (active / locked / expired), shell, valid credentials per layer |

Locking is not revocation, and deleting a certificate file is not revocation either:
revoke with `configure.sh --revoke-client NAME`. This adds the X.509 certificate to the
CRL, the SSH certificate and key to the KRL (propagated to sshd), and removes the
WireGuard peer live. Then `users_delete`.

## Home archive

`USERS_ARCHIVE_HOME=yes` (default) archives the home directory before deletion to
`$SVS_BACKUP_DIR/users/<name>-<UTC>.tar.gz[.age]`, mode 0600:

* with `USERS_ARCHIVE_AGE_RECIPIENTS=age1...,age1...`, the archive is encrypted with
  `age` for these recipients (public keys only; the identity stays offline);
* without recipients, a root-only, **unencrypted** tarball is written and a warning is
  logged.

If the archive cannot be written, the account is **not** deleted.

## What is kept

The PKI index, `ssh-ca/issued.tsv`, the KRL, revoked WireGuard peers (`revoked/`) and the
access trail. Who held which credential stays auditable after the account is gone.
