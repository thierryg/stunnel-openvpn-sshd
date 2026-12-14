# Role `common`

Installs the STUNNEL-VPN-SSH framework on the target (`svs_install_method: git` with a
pinned `svs_version`, or `copy` from the controller checkout), creates
`/etc/stunnel-vpn-ssh` (0750) and `/var/lib/stunnel-vpn-ssh` (0700), writes
`defaults.conf` from `svs_defaults_config`, and optionally applies the `security` module.

It also provides the shared task files used by every module role:

| Task file | Purpose |
|---|---|
| `write_conf.yml` | validated `KEY=value` file in `/etc/stunnel-vpn-ssh/` (`svs_conf_file`, `svs_conf_values`) |
| `run_module.yml` | `bin/configure.sh --module <svs_module>`: `--dry-run` in check mode, `--yes` otherwise; critical gate for `openssh`/`firewall`; `changed` derived from the framework output |

Safety: nothing is changed unless `svs_apply=true` (or in check mode, where nothing is
changed at all). See `docs/ansible/README.md`.
