# Supported distributions

Detection reads `os-release(5)` (`ID`, `ID_LIKE`, `VERSION_ID`); package names, service
names and paths come from [`config/distributions.conf`](../../config/distributions.conf).
A distribution outside this list is **reported, never pretended supported**: installation
stops with exit code 65 and a compatibility report. *Limited* distributions require
`--allow-limited`.

## Support levels

| Family | Distributions / releases | Package manager | Level |
|---|---|---|---|
| Debian | Debian 11, 12, 13 · Ubuntu 20.04, 22.04, 24.04, 26.04 LTS · Linux Mint · LMDE | apt | **supported** |
| Red Hat | RHEL, Rocky, AlmaLinux, Oracle Linux, CentOS Stream 8 / 9 / 10 · Fedora ≥ 39 | dnf (EPEL for OpenVPN and age on EL) | **supported** |
| SUSE | openSUSE Leap 15.x / Tumbleweed · SLES 15 | zypper | **supported** |
| Arch | Arch Linux · Manjaro · EndeavourOS | pacman | **supported** |
| Gentoo | Gentoo | emerge | **limited** (USE flags must enable the required features) |
| Alpine | Alpine Linux | apk | **limited** (OpenRC; no systemd units, cron scheduling) |
| Void | Void Linux | xbps | **limited** (runit) |
| — | NixOS | nix | **unsupported** — declarative system: use NixOS `services.*` options |
| — | Slackware, Clear Linux | — | **unsupported** |
| — | CentOS 7, Debian ≤ 10, non-LTS Ubuntu | — | **unsupported** (end of life) |

UFW is not shipped by RHEL-family or SUSE distributions: there the firewall module uses
nftables, iptables or firewalld.

## What has been verified

Status vocabulary: *Implemented* · *Syntax validated* · *Integration tested* · *Production validated*.

| Verification | Scope | Evidence |
|---|---|---|
| Detection unit tests | 19 `os-release` fixtures (all families, derivatives, EOL, unknown) | `tests/unit/test_os_detection.bats` |
| Detection + package mapping in real images | 14 images, below | `tests/distributions/run-matrix.sh` → [`matrix.md`](../../tests/distributions/matrix.md) |
| Full module installation and integration tests | Debian 13 (container) | `tests/integration/`, `tests/integration/wireguard-over-stunnel/` |
| Production validation | none yet | — |

The matrix runs the framework's own detection inside each official image, then queries the
package manager metadata (EPEL enabled on Enterprise Linux) to confirm that **every mapped
package name exists**:

| Image | Detected | Family / level | Detection | Packages found | Mapped but missing | Unmapped (unavailable) |
|---|---|---|---|---|---|---|
| `debian:12` | Debian 12 | debian / supported | PASS | 19 | none | — |
| `debian:13` | Debian 13 | debian / supported | PASS | 19 | none | — |
| `ubuntu:22.04` | Ubuntu 22.04.5 LTS | debian / supported | PASS | 19 | none | — |
| `ubuntu:24.04` | Ubuntu 24.04.5 LTS | debian / supported | PASS | 19 | none | — |
| `rockylinux/rockylinux:9` | Rocky Linux 9.9 | redhat / supported | PASS | 18 | none | UFW |
| `almalinux:9` | AlmaLinux 9.9 | redhat / supported | PASS | 18 | none | UFW |
| `almalinux:10` | AlmaLinux 10.3 | redhat / supported | PASS | 18 | none | UFW |
| `oraclelinux:9` | Oracle Linux 9.9 | redhat / supported | PASS | 18 | none | UFW |
| `fedora:42` | Fedora 42 | redhat / supported | PASS | 18 | none | UFW |
| `opensuse/leap:15.6` | openSUSE Leap 15.6 | suse / supported | PASS | 18 | none | UFW |
| `opensuse/tumbleweed` | openSUSE Tumbleweed | suse / supported | PASS | 18 | none | UFW |
| `archlinux:latest` | Arch Linux | arch / supported | PASS | 19 | none | — |
| `alpine:3.21` | Alpine 3.21 | alpine / limited | PASS | 19 | none | — |
| `nixos/nix` | no `os-release` | unknown / unsupported | PASS (refused) | — | — | — |

Run on 2026-12-14. "Supported" therefore currently means: *detection and package mapping
verified in real images*; the full installation is integration tested on Debian 13 only.
Integration tests of the modules on the Red Hat, SUSE and Arch images are the next step
before claiming more.
