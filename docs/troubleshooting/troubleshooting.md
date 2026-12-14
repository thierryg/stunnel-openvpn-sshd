# Troubleshooting

## 1. First reflexes

```bash
./bin/healthcheck.sh --all --quiet          # only WARN/FAIL with cause and diagnostic command
./bin/status.sh --all
tail -n 50 logs/svs.log                     # logfmt, one line per event, secrets redacted
ls -t logs/*report*.txt | head -1 | xargs cat   # last operation report
sudo ./bin/restore.sh --list-operations     # every journaled change, by operation id
```

Each post-check failure prints three lines: the problem, the probable `cause`, and a
`diagnostic` command to run.

## 2. Exit codes

| Code | Name | Meaning | What to do |
|---|---|---|---|
| 0 | OK | success | — |
| 64 | USAGE | invalid arguments | `--help` |
| 65 | UNSUPPORTED | distribution/mode not supported or experimental mode not allowed | see supported-distributions.md; `--allow-limited` / `--allow-experimental` only if you accept the risk |
| 66 | PRECHECK | a precondition failed (package missing, port busy, competing firewall manager) | read the preflight lines |
| 67 | VALIDATION | a rendered configuration failed validation (`sshd -t`, `nft -c`, `openvpn --config` test…) | nothing was applied |
| 68 | APPLY | applying failed | report + `restore.sh --rollback <op-id>` |
| 69 | POSTCHECK | applied but post-checks failed | report; rollback if needed |
| 70 | ROLLEDBACK | failure, automatic rollback done | system is back to the previous state; read the report |
| 71 | ABORTED | confirmation refused or timed out | — |
| 77 | PRIV | root required | `sudo` |

## 3. Known problems

| Symptom | Cause | Fix |
|---|---|---|
| SSH certificate login refused, sshd log: `User x not allowed because account is locked` | the account has `!` in `/etc/shadow`; OpenSSH treats it as locked even for certificate logins | `usermod -p '*' x` (the users module creates certificate-only accounts with `*`) |
| every VPN client refused at once | CRL expired (fail closed) | `sudo ./bin/configure.sh --refresh-crl`; check `systemctl status svs-crl-refresh.timer` or `/etc/cron.d/svs-crl-refresh` |
| a revoked client can still connect | service did not reload the CRL / KRL, or an old session is still up | `--refresh-crl`; `--revoke-client` again prints a `[WARN] … not applied to running services` line if a hook is missing |
| `install.sh` exits 65 on Enterprise Linux | OpenVPN / age not found | `dnf install epel-release` |
| `install.sh` exits 65 with WireGuard + stunnel | Architecture B is experimental | add `--allow-experimental` and install the adapters (`third_party/udp-over-tcp/build.sh`) |
| Architecture B: first ping lost, then works | the first WireGuard handshake is sent while `udp2tcp` opens the TCP/TLS connection; WireGuard retries after 5 s | expected; `PersistentKeepalive` keeps the connection open afterwards |
| firewall module refuses to run | another firewall manager is active (e.g. firewalld and UFW) | disable one deliberately, or choose the backend explicitly; the framework never modifies two managers |
| access map shows no location | GeoIP database missing or private addresses | `./bin/access.sh geoip-update --provider dbip --accept-license` |
| `svs-access` alerts "impossible travel" for a mobile user | approximate geolocation of carrier-grade NAT/VPN exits | tune `accesstrail-rules.json` (speed threshold, ignored ASNs) |
| restore refuses an archive | checksum mismatch, MANIFEST mismatch, or unsafe paths in the archive | the archive is corrupted or tampered with; use another backup |
| `backup.sh` exits 64 | no encryption recipient | `--recipient age1…` or `BACKUP_AGE_RECIPIENTS_FILE` |

## 4. Recovering from a lockout

If you lose SSH access despite the safeguards (e.g. network change during the confirmation
window), use the console or out-of-band access:

```bash
cd /path/to/stunnel-openvpn-sshd
sudo ./bin/restore.sh --list-operations
sudo ./bin/restore.sh --rollback <op-id-of-the-ssh-or-firewall-change>
sudo systemctl reload ssh || sudo systemctl reload sshd
```

The previous files are also present as plain copies under
`/var/backups/stunnel-vpn-ssh/<op-id>/files/`.

## 5. Collecting a support bundle

```bash
./bin/status.sh --all --kv > /tmp/svs-status.txt
./bin/healthcheck.sh --all > /tmp/svs-health.txt
```

Never attach `/var/lib/stunnel-vpn-ssh`, private keys, client bundles or unredacted logs.
