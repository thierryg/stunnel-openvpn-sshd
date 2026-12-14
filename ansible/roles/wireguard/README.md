# Role `wireguard`

WireGuard server (native UDP; Architecture B stays experimental).

- Writes `/etc/stunnel-vpn-ssh/wireguard.conf` from `svs_wireguard_config` (validated `KEY=value`).
- Runs `bin/configure.sh --module wireguard`: `--dry-run` in check mode (no change, plan shown),
  `--yes` otherwise. `changed` is derived from the framework output.
- Requires `svs_apply=true` outside check mode.

Variables: see `defaults/main.yml` and `docs/ansible/README.md`.
