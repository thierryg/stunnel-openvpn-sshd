# Ansible deployment

The Ansible layer **deploys and drives** the STUNNEL-VPN-SSH framework. It does not re-implement
any service configuration. Each role:

1. installs the framework on the target, pinned (`svs_install_method: git` + `svs_version`), in `/opt/stunnel-vpn-ssh`;
2. writes the site configuration `/etc/stunnel-vpn-ssh/<file>.conf` (validated `KEY=value`, mode 0640);
3. calls `bin/configure.sh --module <m>`: `--dry-run` in check mode, `--yes` otherwise.

The framework is the single source of truth: preflight, plan, backups, journaled rollback,
post-checks and the installation report come from the framework itself.

## Layout

```
ansible/
├── ansible.cfg  .ansible-lint  .yamllint
├── inventory/{production,staging}.yml      examples, no secrets
├── group_vars/all/main.yml                 deployment settings
├── group_vars/all/vault.yml.example        secrets template → ansible-vault
├── playbooks/  site server client pki users revoke firewall ssh accesstrail backup audit uninstall
└── roles/      common packages firewall pki stunnel openvpn wireguard openssh users accesstrail backup audit
```

Inventory groups: `pki` (CA host: CA private keys stay there), `vpn_servers`, `vpn_clients`.

## Usage

```bash
cd ansible
ansible-playbook playbooks/site.yml --check --diff          # 1. review: changes nothing
ansible-playbook playbooks/site.yml -e svs_apply=true       # 2. apply (explicit confirmation)
ansible-playbook playbooks/ssh.yml -e svs_apply=true -e svs_confirm_critical=true   # SSH: critical
ansible-playbook playbooks/users.yml -e svs_apply=true -e @identities.yml
ansible-playbook playbooks/revoke.yml -e svs_apply=true -e svs_revoke_name=alice -e svs_revoke_reason=keyCompromise
ansible-playbook playbooks/audit.yml                        # read-only
ansible-playbook -i inventory/production.yml ...            # production inventory
```

| Playbook | Hosts | Purpose |
|---|---|---|
| `site.yml` | pki, vpn_servers | `pki.yml` then `server.yml` |
| `pki.yml` | pki | X.509 CA, SSH CA (`certificates` module) |
| `server.yml` | vpn_servers | firewall, stunnel, openvpn/wireguard, openssh, users, accesstrail, in that order |
| `client.yml` | vpn_clients | installs the client bundle, then `bin/install.sh --mode client` |
| `users.yml` | pki, vpn_servers | accounts (`users` module) + identities (`svs_identities`) |
| `revoke.yml` | pki → vpn_servers | `--revoke-client` (X.509 + SSH + WireGuard) and CRL distribution |
| `firewall.yml`, `ssh.yml` | vpn_servers | critical modules (`svs_confirm_critical`) |
| `accesstrail.yml` | vpn_servers | access traceability |
| `backup.yml` | vpn_servers | `bin/backup.sh --encrypted` (age) |
| `audit.yml` | vpn_servers | status, health check, audit (read-only) |
| `uninstall.yml` | vpn_servers | `--uninstall` of each module in reverse order (per-host confirmation) |

## Main variables (`group_vars/all/main.yml`)

| Variable | Default | Meaning |
|---|---|---|
| `svs_install_method` | `git` | `git` (pinned `svs_version`) or `copy` (controller checkout, `svs_source_dir`) |
| `svs_version` | `v0.1.0` | tag or commit, never a moving branch in production |
| `svs_vpn_type` | `openvpn` | `openvpn` \| `wireguard` \| `none` |
| `svs_modules` | all | modules applied by `server.yml`/`pki.yml` |
| `svs_apply` | `false` | confirmation required to change anything |
| `svs_confirm_critical` | `false` | confirmation for `openssh` and `firewall` |
| `svs_<file>_config` | `{}` | content of `/etc/stunnel-vpn-ssh/<file>.conf` (e.g. `svs_stunnel_config`) |
| `svs_environment` | `{}` | extra `SVS_*` variables passed to the framework (e.g. `SVS_INIT`) |
| `svs_identities` | `[]` | `name`, `vpn`, `state` (present/revoked), `csr_file`, `ssh_pubkey_file`, `wg_pubkey`, `principals`, `validity`, `client_host`, `reason` |
| `svs_fetch_bundles` | `false` | fetch issued certificates to `ansible/bundles/` (`no_log`) |
| `svs_backup_recipients` | `[]` | age **public** keys for backups |

Configuration values are validated before writing: keys must match `[A-Z][A-Z0-9_]*`,
values must not contain newlines, backquotes or `$(`. The framework validates the values again (`cfg_load`).

## Check mode and idempotence

* `--check` runs `configure.sh --dry-run`: the framework shows the plan and the diffs, and changes nothing.
  The task reports `changed` when the dry-run says `dry-run: would ...`. Read-only commands
  run in check mode too (`check_mode: false`) so the report reflects the real state.
* On a host where the framework is not deployed yet, check mode cannot run it; it says so.
* `changed` comes from the framework output (`installed file`, `PKI initialized`, `certificate issued`, …):
  `cfg_install_file` does nothing when the content is identical, so a second run reports `changed=0`.

## Secrets (Ansible Vault)

```bash
cp group_vars/all/vault.yml.example group_vars/all/vault.yml
ansible-vault encrypt group_vars/all/vault.yml      # or: ansible-vault create group_vars/all/vault.yml
ansible-playbook playbooks/site.yml --ask-vault-pass -e svs_apply=true
```

* Inventories and `main.yml` contain no secret.
* CA private keys are created **on the PKI host** and never leave it. The recommended flow
  sends a CSR (`csr_file`) and an SSH public key: no private key travels at all.
  If a key was generated on the PKI host, `svs_fetch_bundles` and `client.yml` copy it with `no_log: true`, mode 0600.
* The root CA passphrase (`svs_pki_protect_root: true`) is written 0400 from the vault and
  passed through a file (`SVS_PKI_ROOT_PASSFILE`), never on a command line.

## Safety

* No change without `svs_apply=true`; check mode never changes the host.
* `openssh`/`firewall`: `svs_confirm_critical=true` sets `SVS_OP_ID` and `SVS_CONFIRM_CRITICAL` for the framework,
  which keeps its own anti-lockout safeguards (`sshd -t`, auto-rollback timer, keeping the admin session).
* `uninstall.yml` requires `-e svs_uninstall_confirm=<inventory_hostname>`. PKI and the access database are kept.
* A module missing from the deployed framework version makes the run fail. It is never skipped silently.

## Tests (container only)

`tests/iac/run.sh`: yamllint, ansible-lint (profile `production`), `--syntax-check` of the 12 playbooks,
then `tests/iac/test_ansible.bats` as root in the disposable `svs-test:trixie` container
(`connection: local`): check mode on a fresh host (no change), refusal without confirmation, apply,
idempotence (`changed=0`), check mode on a deployed host (identical files),
identities (create/revoke/idempotence), critical gate, configuration validation, read-only audit.

## Limitations

* The real run covers only the modules that work in a container (`certificates`, `accesstrail`).
  The `firewall`, `stunnel`, `openvpn`, `wireguard`, `openssh`, `users`, `security` roles were not run
  against those modules here: they follow the CLI contract. Validate them on a disposable VM.
* `client.yml`, `backup.yml` and the health/audit part of `audit.yml` call `bin/install.sh`,
  `bin/backup.sh`, `bin/healthcheck.sh` and `bin/audit.sh`. When these are absent, they fail
  explicitly (or, for audit, report them as unavailable).
* Only one run at a time per host: the framework takes a lock.
