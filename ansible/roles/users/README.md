# Role `users`

Administrative accounts (users module) and identities (certificates, SSH certificates, WireGuard peers) on the PKI host.

- Writes `/etc/stunnel-vpn-ssh/users.conf` from `svs_users_config` (validated `KEY=value`).
- Runs `bin/configure.sh --module users`: `--dry-run` in check mode (no change, plan shown),
  `--yes` otherwise. `changed` is derived from the framework output.
- Requires `svs_apply=true` outside check mode.

Variables: see `defaults/main.yml` and `docs/ansible/README.md`.
