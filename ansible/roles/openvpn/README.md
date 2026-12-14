# Role `openvpn`

OpenVPN server (TCP on loopback behind stunnel, or native UDP).

- Writes `/etc/stunnel-vpn-ssh/vpn.conf` from `svs_openvpn_config` (validated `KEY=value`).
- Runs `bin/configure.sh --module openvpn`: `--dry-run` in check mode (no change, plan shown),
  `--yes` otherwise. `changed` is derived from the framework output.
- Requires `svs_apply=true` outside check mode.

Variables: see `defaults/main.yml` and `docs/ansible/README.md`.
