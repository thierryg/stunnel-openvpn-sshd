# Role `accesstrail`

Access traceability: collector, retention, alerts, GeoIP.

- Writes `/etc/stunnel-vpn-ssh/accesstrail.conf` from `svs_accesstrail_config` (validated `KEY=value`).
- Runs `bin/configure.sh --module accesstrail`: `--dry-run` in check mode (no change, plan shown),
  `--yes` otherwise. `changed` is derived from the framework output.
- Requires `svs_apply=true` outside check mode.

Variables: see `defaults/main.yml` and `docs/ansible/README.md`.
