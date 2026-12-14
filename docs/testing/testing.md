# Testing

**No test changes the host system.** Every test that touches system state runs in a
disposable container built from [`tests/container/Dockerfile`](../../tests/container/Dockerfile)
(Debian 13 with the service packages and audit tools), removed at the end of the run.

## Entry points

| Command | What | Privileges inside the container |
|---|---|---|
| `make image` | build `svs-test:trixie` | — |
| `make lint` | shellcheck on every shell script, Python syntax check | host, read-only |
| `make unit` | bats unit tests (`tests/unit`, ~150) | unprivileged user `tester` |
| `make accesstrail` | pytest of the access engine (`tests/accesstrail`) | `tester` |
| `make integration` | bats integration tests (`tests/integration`) | root, `--netns` (see below) |
| `make iac` | yamllint, ansible-lint (production profile), playbook syntax, real Ansible run, Salt render harness | root |
| `make arch-b` | Architecture B end to end: 2 clients + 1 server containers, dedicated Docker network | NET_ADMIN, host `wireguard` module |
| `make distributions` | detection + package mapping in 14 official images | default |
| `make test` | lint + unit + accesstrail + integration + iac | — |

`tests/run-in-container.sh [--root] [--privileged-net|--netns] -- CMD` runs any command in a
fresh container. `--netns` adds `CAP_SYS_ADMIN` and relaxes AppArmor/masked paths so tests can
create network namespaces (firewall probes, full installation). Tests run with it only write
namespaced settings (`net.*`), never host-global sysctls.

## Writing tests

- Unit tests `load helpers` and call `svs_setup`: private `SVS_ETC`, `SVS_STATE`,
  `SVS_BACKUP_DIR`, `SVS_LOG_DIR` under `BATS_TEST_TMPDIR`; bats's own EXIT trap is preserved.
- A bare `! cmd` line never fails a bats test: use `refute cmd`.
- Integration tests start with `[ -f /.dockerenv ] || skip` and never run on a host.
- Never print or assert on private key material; assert that it is *absent* from logs.

## Status vocabulary

| Label | Meaning |
|---|---|
| Implemented | code exists |
| Syntax validated | rendered and accepted by the real tool's checker (`sshd -t`, `nft -c`, `systemd-analyze verify`, `firewall-offline-cmd`, `ufw --dry-run`, `salt` render) |
| Integration tested | exercised for real in containers (real daemons, real handshakes, real packets) |
| Production validated | validated on real hosts by an operator — **none yet** |

## Coverage gaps (known)

- systemd unit paths (reloads, timers, `systemd-run` rollback) — containers run without systemd;
  units are only checked with `systemd-analyze verify`.
- firewalld and UFW as running daemons (no D-Bus/systemd in the container).
- Full installation on non-Debian distributions (the matrix covers detection and packages only).
- SaltStack execution (`salt-call` is not packaged in Debian 13; states are rendered and parsed).
- Architecture B performance under packet loss.

## Last full regression

See the final report in [PROGRESS.md](../../PROGRESS.md).
