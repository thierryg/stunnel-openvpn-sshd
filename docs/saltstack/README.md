# SaltStack deployment

Like the Ansible layer, the Salt states **deploy and drive** the framework
(`bin/configure.sh --module <m>`). They do not re-implement any service configuration.

> **Test status**: the `.sls` files and the pillar were rendered (Jinja2 + YAML) and checked
> structurally by `tests/iac/salt_render.py`. **`salt-call` itself was not executed**: Salt is not
> packaged in Debian 13 (test image). Validate on a VM with Salt before production use.

## Layout

```
saltstack/
├── salt/top.sls                         assignment by grain "roles" (svs-pki, vpn-server)
├── salt/svs/map.jinja  macros.jinja     defaults + pillar "svs"; module_state() macro
├── salt/svs/{init,packages,firewall,pki,stunnel,openvpn,wireguard,openssh,users,accesstrail,backup,audit}.sls
└── pillar/top.sls  pillar/svs/{defaults,users}.sls  pillar/svs/secrets.sls.example (#!yaml|gpg)
```

## Usage

```bash
salt 'vpn01*' grains.append roles svs-pki
salt 'vpn01*' grains.append roles vpn-server
salt 'vpn01*' state.apply test=True            # review: the framework runs in --dry-run
salt 'vpn01*' state.apply                       # apply
salt 'vpn01*' state.apply svs.openssh pillar='{"svs": {"confirm_critical": true}}'
salt 'vpn01*' state.apply svs.audit
```

### Masterless (`salt-call --local`)

```bash
sudo mkdir -p /srv && sudo cp -r saltstack/salt /srv/salt && sudo cp -r saltstack/pillar /srv/pillar
sudo salt-call --local grains.append roles svs-pki
sudo salt-call --local grains.append roles vpn-server
sudo salt-call --local state.apply test=True
sudo salt-call --local state.apply
```

With `install_method: file`, put a copy of the framework (pinned version) in `/srv/salt/svs-framework/`.

## Pillar `svs`

| Key | Default | Meaning |
|---|---|---|
| `install_method` / `git_repo` / `version` | `git`, …, `v0.1.0` | pinned framework source |
| `vpn_type`, `modules` | `openvpn`, all | modules to apply |
| `confirm_critical` | `false` | confirmation for `openssh`/`firewall` (`SVS_OP_ID` + `SVS_CONFIRM_CRITICAL`) |
| `config` | `{file.conf: {KEY: value}}` | written to `/etc/stunnel-vpn-ssh/` (validated; invalid → failed state) |
| `environment` | `{}` | extra `SVS_*` variables |
| `identities` | `[]` | `name`, `vpn`, `state`, `csr_source`, `ssh_pubkey_source`, `wg_pubkey`, `principals`, `validity`, `client_host`, `reason` (PKI minion only) |
| `backup_recipients` | `[]` | age **public** keys |
| `pki_protect_root` | `false` | root CA passphrase from `svs:secrets:pki_root_passphrase` |

## test=True and idempotence

* In `test=True`, Salt does not run `cmd.run`, but it does evaluate `onlyif`. The `onlyif` condition runs
  `configure.sh --dry-run` (which changes nothing): the module appears in the report only if the framework plans a change.
* In a real run, the same `onlyif` avoids calling the module when nothing would change: a second
  `state.apply` reports no change for the modules.
* Identities: `unless`/`onlyif` on `--list-certificates`. Creation and revocation are not repeated.
* `audit.sls` runs read-only commands, which Salt reports as "changed" (inherent to `cmd.run`).

## Secrets (GPG renderer)

```bash
gpg --gen-key                                       # key of the master (homedir /etc/salt/gpgkeys)
echo -n 'passphrase' | gpg --armor --batch --trust-model always --encrypt -r salt-master@example.net
cp pillar/svs/secrets.sls.example pillar/svs/secrets.sls   # paste the PGP block, uncomment in pillar/top.sls
```

The file starts with `#!yaml|gpg`: values are decrypted by the master only. No secret is in
`defaults.sls`/`users.sls`. The passphrase is written with `contents_pillar` (0400, `show_changes: False`).
CA private keys stay on the `svs-pki` minion.

## Safety

* Critical modules without `confirm_critical`: `test.fail_without_changes` state with an explicit message.
* Invalid configuration (key, `$(`, backquote, newline), invalid identity name or unsupported
  family: failed state. Nothing is ever skipped silently.
* The framework keeps its own safeguards (backup, rollback, `sshd -t`, anti-lockout timer).

## Limitations

* `salt-call` not executed (see above). Salt-specific Jinja filters (`regex_match`, `quote`, `yaml_squote`, `tojson`)
  are emulated by the test harness. Their real behaviour must be confirmed with Salt.
* As with Ansible, only `certificates` and `accesstrail` were applied in a container, via Ansible.
