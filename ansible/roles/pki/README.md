# Role `pki`

X.509 root/issuing CA, SSH user/host CA, WireGuard server key — on the PKI host only. CA private keys never leave it.

- Writes `/etc/stunnel-vpn-ssh/pki.conf` from `svs_pki_config` (validated `KEY=value`).
- Runs `bin/configure.sh --module certificates`: `--dry-run` in check mode (no change, plan shown),
  `--yes` otherwise. `changed` is derived from the framework output.
- Requires `svs_apply=true` outside check mode.

Variables: see `defaults/main.yml` and `docs/ansible/README.md`.
