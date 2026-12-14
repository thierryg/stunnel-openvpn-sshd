# Role `firewall`

Firewall policy through the framework firewall abstraction (nftables, iptables, firewalld, UFW). Critical: needs svs_confirm_critical=true.

- Writes `/etc/stunnel-vpn-ssh/firewall.conf` from `svs_firewall_config` (validated `KEY=value`).
- Runs `bin/configure.sh --module firewall`: `--dry-run` in check mode (no change, plan shown),
  `--yes` otherwise. `changed` is derived from the framework output.
- Requires `svs_apply=true` outside check mode and `svs_confirm_critical=true` (lockout risk).

Variables: see `defaults/main.yml` and `docs/ansible/README.md`.
