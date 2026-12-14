# Role `stunnel`

TLS entry point (mutual TLS, CRL) in front of OpenVPN.

- Writes `/etc/stunnel-vpn-ssh/stunnel.conf` from `svs_stunnel_config` (validated `KEY=value`).
- Runs `bin/configure.sh --module stunnel`: `--dry-run` in check mode (no change, plan shown),
  `--yes` otherwise. `changed` is derived from the framework output.
- Requires `svs_apply=true` outside check mode.

Variables: see `defaults/main.yml` and `docs/ansible/README.md`.
