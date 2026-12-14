# Host hardening (security module)

**Status:** Implemented · unit tested (rendering, validation, value read-back).
**Not integration tested.** In the test container `/proc/sys` is read-only, and auditd
and a fail2ban server cannot run. The fail2ban jail is checked with `fail2ban-client -t`
against a private copy of the configuration.

SELinux and AppArmor are **never disabled or relaxed**. Their state is recorded before
installation, and the installation fails if it changed.

## 1. sysctl drop-in: /etc/sysctl.d/90-svs.conf

| Key | Value | Why |
|---|---|---|
| `net.ipv4.conf.{all,default}.rp_filter` | 1 (strict) or 2 (loose) | anti-spoofing. `SECURITY_RP_FILTER=auto` selects 2 when the host has several default routes or policy-routing rules (strict mode would drop legitimate asymmetric traffic), 1 otherwise |
| `net.ipv4.conf.{all,default}.accept_redirects`, `secure_redirects`, `net.ipv6.conf.{all,default}.accept_redirects` | 0 | ICMP redirects can rewrite routes |
| `net.ipv4.conf.{all,default}.send_redirects` | 0 | a VPN gateway must not advertise routes |
| `net.ipv{4,6}.conf.{all,default}.accept_source_route` | 0 | |
| `net.ipv4.tcp_syncookies` | 1 | SYN flood |
| `net.ipv4.conf.all.log_martians` | 1 | spoofed sources are logged |
| `net.ipv4.icmp_echo_ignore_broadcasts`, `icmp_ignore_bogus_error_responses` | 1 | |
| `kernel.kptr_restrict` | 2 | hides kernel pointers |
| `kernel.dmesg_restrict` | 1 | |
| `net.ipv4.ip_forward` | **1 only when `SECURITY_IP_FORWARD=yes`** | see below |

### ip_forward

* **Not needed** when VPN clients only reach services on the VPN server itself, which is
  the default use: SSH on the VPN address, plus local services.
* **Needed** when clients must reach networks behind the server (`WG_CLIENT_ROUTES`, or
  routes pushed by OpenVPN). Set `SECURITY_IP_FORWARD=yes`. The firewall module then
  filters forwarded traffic (default deny).
* The framework **never writes `ip_forward = 0`**. A host that already forwards (a router,
  or a container host) is left as it is, and the preflight reports it.

The values in force before installation are saved in
`$SVS_STATE/security/sysctl.before` and restored by uninstall.

The post-check reads **every** key back with `sysctl -n`. It reports files that load
after `90-svs.conf` and set a different value: later files in `/etc/sysctl.d`,
`/run/sysctl.d` and `/usr/lib/sysctl.d`, as well as `/etc/sysctl.conf`. These would
override the policy at boot.

## 2. fail2ban (optional: SECURITY_FAIL2BAN=yes)

The module writes `/etc/fail2ban/jail.d/svs-sshd.local` with the following settings:
`[sshd]` on `SSH_PORT`; backend `systemd` under systemd, `auto` otherwise; `maxretry`,
`findtime` and `bantime` from the configuration; and `ignoreip = 127.0.0.1/8 ::1` plus
`SECURITY_FAIL2BAN_IGNOREIP`. The ban action follows the active firewall manager:
`nftables-multiport`, `firewallcmd-rich-rules` or `ufw`, otherwise the distribution
default.

The configuration is validated with `fail2ban-client -t`. If validation fails, the jail
is removed and nothing is reloaded. Other files that also configure `[sshd]` are
reported.

Because sshd listens on the VPN address only, the clients it can ban are already
VPN-authenticated. Add the management network to `SECURITY_FAIL2BAN_IGNOREIP` so that an
operator cannot ban themselves.

## 3. auditd (optional: SECURITY_AUDITD=yes)

The module writes `/etc/audit/rules.d/90-svs.rules`, which sets write and attribute
watches (`-p wa`). Watches are set only on paths that exist:

| Key | Paths |
|---|---|
| `svs-config` | `/etc/stunnel-vpn-ssh` |
| `svs-state` | `/var/lib/stunnel-vpn-ssh` (PKI, CA, registries) |
| `svs-sshd` | `/etc/ssh/sshd_config`, `sshd_config.d`, `/etc/ssh/svs` |
| `svs-vpn` | `/etc/wireguard`, `/etc/openvpn` |
| `svs-tls` | `/etc/stunnel` |
| `svs-sysctl` | the drop-in |
| `svs-priv` | `/etc/sudoers`, `/etc/sudoers.d` |

Rules are loaded with `augenrules --load` (or `auditctl -R`). The module never makes them
immutable (`-e 2`). If the running rules are already immutable, the preflight warns that
the new rules apply at next boot. To search: `ausearch -k svs-sshd`.

## 4. Uninstall

Uninstall removes the three files after confirmation. It restores the saved sysctl values
and reloads fail2ban and the audit rules.
