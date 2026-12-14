#!/usr/bin/env bash
# tests/distributions/run-matrix.sh — distribution matrix (containers only).
#
# For each image: copy the repository, run the framework's detection (bin/status.sh --kv),
# compare with the expected family/support level, then query the package manager metadata
# to verify that every package name mapped in config/distributions.conf really exists
# (EPEL enabled on Enterprise Linux, as documented). Writes tests/distributions/matrix.tsv
# and matrix.md. Usage: run-matrix.sh [IMAGE...]
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$ROOT/tests/distributions"
# image | expected family | expected support
DEFAULT_MATRIX=(
  "debian:12|debian|supported" "debian:13|debian|supported"
  "ubuntu:22.04|debian|supported" "ubuntu:24.04|debian|supported"
  "rockylinux/rockylinux:9|redhat|supported" "almalinux:9|redhat|supported" "almalinux:10|redhat|supported"
  "oraclelinux:9|redhat|supported" "fedora:42|redhat|supported"
  "opensuse/leap:15.6|suse|supported" "opensuse/tumbleweed|suse|supported"
  "archlinux:latest|arch|supported" "alpine:3.21|alpine|limited" "nixos/nix|unknown|unsupported"
)
LOGICAL=(STUNNEL OPENVPN WIREGUARD OPENSSH OPENSSL NFTABLES IPTABLES FIREWALLD UFW DIALOG AGE GNUPG SQLITE MMDB PYTHON3 CURL SUDO FAIL2BAN AUDITD)

inner() {  # runs inside the distribution container (POSIX sh until bash exists)
cat <<'SH'
set -u
if ! command -v bash >/dev/null 2>&1; then
  if command -v apk >/dev/null; then apk add -q bash coreutils >/dev/null 2>&1
  elif command -v nix-env >/dev/null; then :; fi
fi
cd /svs
if command -v bash >/dev/null 2>&1; then
  SVS_LOG_DIR=/tmp/svslogs SVS_QUIET=1 bash bin/status.sh --system --kv 2>/dev/null | grep -E '^(distribution|family|support|package_manager|init)='
fi
fam=$(SVS_LOG_DIR=/tmp/svslogs SVS_QUIET=1 bash bin/status.sh --system --kv 2>/dev/null | sed -n 's/^family=//p' | tr a-z A-Z)
[ -n "$fam" ] || exit 0
# refresh metadata
if command -v apt-get >/dev/null; then apt-get update -qq >/dev/null 2>&1
elif command -v dnf >/dev/null; then
  . /etc/os-release
  case "$ID" in rhel|rocky|almalinux|ol|centos) dnf -q -y install epel-release >/dev/null 2>&1 || dnf -q -y install oracle-epel-release-el${VERSION_ID%%.*} >/dev/null 2>&1 || true ;; esac
  dnf -q makecache >/dev/null 2>&1
elif command -v zypper >/dev/null; then zypper -q -n refresh >/dev/null 2>&1
elif command -v pacman >/dev/null; then pacman -Sy --noconfirm >/dev/null 2>&1
elif command -v apk >/dev/null; then apk update -q >/dev/null 2>&1; fi
exists() {
  if command -v apt-cache >/dev/null; then apt-cache show "$1" >/dev/null 2>&1
  elif command -v dnf >/dev/null; then dnf -q list --available --installed "$1" >/dev/null 2>&1 || dnf -q repoquery --whatprovides "$1" 2>/dev/null | grep -q .
  elif command -v zypper >/dev/null; then zypper -q -n search -x "$1" >/dev/null 2>&1 || zypper -n what-provides "$1" 2>/dev/null | grep -q '^[a-z ]*|' 
  elif command -v pacman >/dev/null; then pacman -Si "$1" >/dev/null 2>&1 || pacman -Qi "$1" >/dev/null 2>&1
  elif command -v apk >/dev/null; then apk search -q -x "$1" 2>/dev/null | grep -q .
  else return 2; fi
}
for l in $LOGICAL; do
  names=$(sed -n "s/^PKG_${fam}_${l}=\([^#]*\).*/\1/p" config/distributions.conf | tail -n1 | sed 's/[[:space:]]*$//')
  if [ -z "$names" ]; then echo "pkg|$l|-|unmapped"; continue; fi
  st=ok; for n in $names; do exists "$n" || st=missing; done
  echo "pkg|$l|$names|$st"
done
SH
}

(($#)) && matrix=("$@") || matrix=("${DEFAULT_MATRIX[@]}")
: > "$OUT/matrix.tsv"
stage=$(mktemp -d) name=""
trap 'rm -rf "$stage"; [[ -n $name ]] && docker rm -f "$name" >/dev/null 2>&1; true' EXIT
tar -C "$ROOT" --exclude=./logs --exclude=./.git --exclude=./tests --exclude=./third_party -cf - . | tar -C "$stage" -xf -
for entry in "${matrix[@]}"; do
  IFS='|' read -r image efam esup <<< "$entry"
  [[ -n ${efam:-} ]] || { efam='?'; esup='?'; }
  name="svs-distro-$$-$RANDOM"
  echo "### $image" >&2
  if ! docker pull -q "$image" >/dev/null 2>&1; then printf '%s\t-\t-\tIMAGE_UNAVAILABLE\n' "$image" >> "$OUT/matrix.tsv"; continue; fi
  docker create --name "$name" "$image" sleep 3600 >/dev/null
  docker start "$name" >/dev/null
  docker exec "$name" mkdir -p /svs
  if ! docker cp "$stage/." "$name:/svs"; then   # docker cp: no tar needed inside minimal images
      docker rm -f "$name" >/dev/null; printf '%s\t-\t-\tCOPY_FAILED\n' "$image" >> "$OUT/matrix.tsv"; continue
  fi
  res=$(docker exec -e LOGICAL="${LOGICAL[*]}" "$name" sh -c "$(inner)" 2>/dev/null || true)
  docker rm -f "$name" >/dev/null; name=""
  fam=$(sed -n 's/^family=//p' <<< "$res"); sup=$(sed -n 's/^support=//p' <<< "$res"); dist=$(sed -n 's/^distribution=//p' <<< "$res")
  verdict=PASS
  [[ $fam == "$efam" && $sup == "$esup" ]] || verdict="FAIL(expected $efam/$esup)"
  missing=$(awk -F'|' '$1=="pkg" && $4=="missing" {print $2"="$3}' <<< "$res" | paste -sd' ' -)
  unmapped=$(awk -F'|' '$1=="pkg" && $4=="unmapped" {print $2}' <<< "$res" | paste -sd' ' -)
  okc=$(grep -c '^pkg|.*|ok$' <<< "$res" || true)
  printf '%s\t%s\t%s/%s\t%s\tok=%s\tmissing=%s\tunavailable=%s\n' "$image" "${dist:-?}" "${fam:-?}" "${sup:-?}" "$verdict" "$okc" "${missing:-none}" "${unmapped:-none}" >> "$OUT/matrix.tsv"
done
{
  echo "# Distribution matrix (generated $(date -u +%F) by tests/distributions/run-matrix.sh)"
  echo
  echo "| Image | Detected distribution | Family / support | Detection | Packages found | Mapped but missing | Not available (unmapped) |"
  echo "|---|---|---|---|---|---|---|"
  awk -F'\t' '{printf "| `%s` | %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, substr($5,4), substr($6,9), substr($7,13)}' "$OUT/matrix.tsv"
} > "$OUT/matrix.md"
cat "$OUT/matrix.md"
