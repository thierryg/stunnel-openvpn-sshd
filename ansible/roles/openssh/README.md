# Role `openssh`

OpenSSH hardening drop-in, SSH CA trust, KRL. Critical: needs svs_confirm_critical=true.

- Writes `/etc/stunnel-vpn-ssh/ssh.conf` from `svs_ssh_config` (validated `KEY=value`).
- Runs `bin/configure.sh --module openssh`: `--dry-run` in check mode (no change, plan shown),
  `--yes` otherwise. `changed` is derived from the framework output.
- Requires `svs_apply=true` outside check mode and `svs_confirm_critical=true` (lockout risk).

Variables: see `defaults/main.yml` and `docs/ansible/README.md`.
