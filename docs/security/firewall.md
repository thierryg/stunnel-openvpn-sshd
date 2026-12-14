# Firewall: design, safety and limits

This page covers how the framework changes a host firewall without locking the administrator
out and without disturbing rules it does not own. For what each profile allows, see
[firewall profiles](../networking/firewall-profiles.md).

Code: `src/firewall/fw.sh` (detection, policy model, safe apply), `src/firewall/backends/*.sh`
(one file per manager), `src/firewall/rollback-watcher.sh` (anti-lockout timer) and
`modules/firewall/module.sh` (module interface).

## One manager, and only the framework's objects

`fw_detect` finds the manager that currently owns the policy. It checks, in order:

1. firewalld (if running);
2. UFW (if active);
3. native nftables tables (the tables iptables-nft creates are not counted);
4. iptables (nf_tables or legacy);
5. nothing.

The framework changes **exactly one** manager. Other active managers (Docker, libvirt,
leftover iptables-legacy rules) are listed in a warning and left alone. If `FW_BACKEND` names a
manager other than the active one, the operator must answer `confirm_critical` (type the
operation id). In non-interactive mode they must set both `SVS_ASSUME_YES=1` and
`SVS_CONFIRM_CRITICAL=<op id>`.

| Backend | Objects owned by the framework (nothing else is created, changed or flushed) |
|---|---|
| nftables | table `inet svs` (sets, chains `input`, `forward`, `postrouting`) |
| iptables / ip6tables | chains `SVS-INPUT`, `SVS-FORWARD` (filter) and `SVS-POSTROUTING` (nat), plus a single jump at position 1 of `INPUT`/`FORWARD`/`POSTROUTING` |
| firewalld | zones `svs` and `svs-vpn`, services `svs-transport` and `svs-ssh`, policies `svs-vpn-out` and `svs-vpn-nat`. It also **moves** the external and VPN interfaces into those zones. The previous zone is recorded and restored. |
| UFW | rules commented `svs` |

Built-in chain policies, UFW default policies and other tables/zones are never changed.
`nft flush ruleset` and `iptables -F` are never used.

### nftables
- The rendered file is `table inet svs` / `delete table inet svs` / `table inet svs { … }`.
  nft loads it as a single transaction.
- It is checked with `nft -c -f` before it is applied.
- The input chain hooks at `priority filter` with `policy drop`.
- In nftables a drop in any base chain is final. So this chain is the effective input policy,
  even when other tables accept the packet.
- Interfaces listed in `FW_TRUSTED_INTERFACES` (for example `docker0`, `virbr0`) are accepted
  here. Their own manager keeps controlling them.

### iptables
- The rendered file has two `iptables-restore` sections, `#@ipv4` and `#@ipv6`.
- Each section declares only the `SVS-*` chains, so loading it with `--noflush` flushes only
  those chains.
- Validation uses `iptables-restore --test --noflush`.
- The jump is re-inserted at position 1 and kept unique.
- `SVS-INPUT` ends with `-j DROP`, which is the effective policy. The built-in policies stay
  unchanged.
- Both variants work: the distribution default `iptables` (nf_tables), and legacy
  (`SVS_FW_IPTABLES=iptables-legacy`, `SVS_FW_IP6TABLES=ip6tables-legacy`).

### firewalld
- The rendered file has one `firewall-cmd --permanent` command per line, with TAB-separated
  arguments.
- Every option is checked against a whitelist before anything runs. Options such as
  `--direct`, `--remove-service` or `--zone=public` are refused.
- Validation replays the file with `firewall-offline-cmd --system-config <private copy of
  /etc/firewalld>`, then runs `--check-config`. Nothing live is touched.
- Apply writes the permanent configuration and then runs `firewall-cmd --reload`. Zones,
  services and policies cannot be created in the runtime configuration alone, so "runtime
  first" is not possible.
- The anti-lockout timer still covers the change.

### UFW
- The rendered file has one rule per line. Each token is checked against a whitelist.
- Validation runs `ufw --dry-run` on every rule.
- Rules are added with `comment 'svs'`. Removal deletes exactly the rules that `ufw show added`
  lists with that comment.
- The incoming default policy must already be deny or reject. It is checked, never changed.
- `FW_NAT=yes` is refused, because masquerading would need edits to `before.rules`.
- A foreign rule that opens SSH to every source is reported by the post-check, not deleted.

## Anti-lockout (`fw_apply_safe`)

1. Render the profile and validate it with the backend's real tool. On failure nothing changes.
   In dry-run mode (`SVS_DRY_RUN=1`) the ruleset is printed and the procedure stops here.
2. **Session check.** If `$SSH_CONNECTION` comes from an address outside the VPN networks and
   outside `FW_MANAGEMENT_CIDRS`, the change is refused (exit 66) before anything is touched.
   The override is `SVS_FW_ALLOW_SESSION_LOSS=1`.
3. `confirm_critical`.
4. **Save** the framework's current objects into `$SVS_STATE/firewall/ops/<op>/`. Also save a
   fingerprint of every **foreign** rule.
5. **Apply.** On failure, restore immediately (exit 70).
6. Start a **detached watcher**: `systemd-run` when systemd is present, otherwise
   `setsid nohup`. The watcher survives the loss of the SSH session that started it.
7. The operator confirms **from a new session**, within `FW_ROLLBACK_TIMEOUT` seconds (90 by
   default; allowed range 30–3600). Opening a new session proves that new connections still
   work. To confirm, run either of:

   ```
   sudo touch /var/lib/stunnel-vpn-ssh/firewall/ops/<op>/confirm
   ```
   ```
   fw_confirm <op>     # the CLI wrapper, see "Requested wiring" below
   ```

8. With a confirmation, the watcher persists the ruleset and writes `result=kept`. Without
   one, or on SIGTERM/SIGHUP, it restores the saved state and writes `result=rolled-back`.
   - Restoring the nftables table is a single transaction. If the table did not exist before,
     it is deleted.
   - Restoring iptables re-declares the saved chains and deletes chains that did not exist.
   - Restoring firewalld deletes the svs objects, puts back the saved XML, rebinds the
     interfaces to their previous zones and reloads.
   - Restoring UFW deletes the `svs` rules and replays the saved ones in the renderer's order.

### Persistence
- Persistence happens only after confirmation, through the change journal, so it can be rolled
  back. Set `FW_PERSIST=no` to disable it.
- nftables and iptables: the confirmed ruleset goes to `/etc/stunnel-vpn-ssh/firewall/svs.<backend>`.
  A boot loader is installed with it:
  - `/usr/local/lib/stunnel-vpn-ssh/firewall/svs-firewall-boot`;
  - `svs-firewall.service` (systemd, `Before=network-pre.target`) or
    `/etc/local.d/svs-firewall.start` (OpenRC);
  - with another init system, a warning says the ruleset will not be reloaded at boot.

  The loader loads only the framework's objects. It never replaces `/etc/nftables.conf` or
  `/etc/iptables/rules.v4`.
- firewalld and UFW persist their own configuration.

## Post-checks (`firewall_postcheck`)

- The framework's objects are present: table, chains or jump at position 1, zone target, or
  `svs` rules.
- The default policy is drop.
- Any unconfirmed operation still pending is reported.
- Foreign rules are compared with the fingerprint taken by the last operation. A difference is
  reported as a warning, because another tool changed them.
- Live flows, for the nftables and iptables backends:
  - a temporary netns joined by a veth pair on `198.18.255.0/30` (RFC 2544) probes each TCP
    transport port, which must not be filtered (it must be filtered for a source outside
    `FW_CLIENT_SOURCE_CIDRS` in strict/high);
  - it also probes the SSH port, which must be filtered from that non-VPN source;
  - set `SVS_FW_PROBE=no` to skip the probe;
  - without CAP_SYS_ADMIN, or without `ip netns`, it is reported as "not probed".

## Rollback and removal

- Automatic rollback: the watcher, described above.
- Change journal: `restore.sh --rollback <op>` undoes the persisted files.
- `firewall_uninstall` asks for `confirm_critical`, then removes only the framework's objects
  (and the firewalld interface bindings) and the boot loader.

## Tested, and what is not

Every test runs in containers (`tests/run-in-container.sh`):

| Area | How | Result |
|---|---|---|
| Rendering, all 4 backends × 5 profiles, input validation, custom grammar, whitelists, anti-lockout session check, watcher (fake backend), confirmation | `tests/unit/test_firewall_render.bats`, no root | real |
| nftables and iptables (nf_tables **and** legacy) against the kernel | `tests/integration/test_firewall_apply.bats`: client namespaces (public `198.51.100.2`, "VPN" `10.99.0.2` behind a veth named `tun0`) probe `socat` listeners | real: flows, foreign table/rules untouched, kept on confirmation, **automatic rollback without it**, restore of the previous ruleset, removal leaves no `svs` object, NAT chain |
| firewalld | `tests/integration/test_firewall_offline.bats`: every profile validated by `firewall-offline-cmd`; apply/restore/remove on the **permanent** configuration | real for the configuration. **Not tested:** enforcement by a running firewalld, which needs D-Bus and systemd in the container |
| UFW | same file: every profile validated by `ufw --dry-run`; apply/restore/remove with UFW **inactive** | real for the rule set. **Not tested:** enforcement by an active UFW, which cannot be enabled in this container |

The integration tests need `CAP_SYS_ADMIN`, `apparmor=unconfined` and
`systempaths=unconfined` to create network namespaces (see the runner note in the module
report).
