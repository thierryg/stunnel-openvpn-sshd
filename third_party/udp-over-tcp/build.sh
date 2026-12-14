#!/usr/bin/env bash
# third_party/udp-over-tcp/build.sh — rebuild Mullvad's tcp2udp/udp2tcp from the pinned tag
# in a disposable container and compare with MANIFEST. Binaries land in ./bin (gitignored).
# --locked: dependency versions come from the upstream Cargo.lock (its hash is checked).
# Optional features (statsd/cadence) are not built. Rust builds are not guaranteed
# bit-for-bit reproducible across toolchains: a hash mismatch is reported, never ignored.
set -Eeuo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
m() { sed -n "s/^$1=//p" "$here/MANIFEST"; }
name="svs-uot-build-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" "$(m UOT_BUILD_IMAGE)" sleep 7200 >/dev/null
docker exec "$name" sh -c "set -e; apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git ca-certificates >/dev/null
  git clone -q --depth 1 --branch '$(m UOT_TAG)' '$(m UOT_REPO)' /src; cd /src
  test \"\$(git rev-parse HEAD)\" = '$(m UOT_COMMIT)' || { echo 'tag does not point to the pinned commit' >&2; exit 1; }
  test \"\$(sha256sum Cargo.lock | cut -d' ' -f1)\" = '$(m UOT_CARGO_LOCK_SHA256)' || { echo 'Cargo.lock changed' >&2; exit 1; }
  $(m UOT_BUILD_CMD)"
mkdir -p "$here/bin"
docker cp "$name:/src/target/release/tcp2udp" "$here/bin/"
docker cp "$name:/src/target/release/udp2tcp" "$here/bin/"
rc=0
for b in tcp2udp udp2tcp; do
    want=$(m "UOT_${b^^}_SHA256"); got=$(sha256sum "$here/bin/$b" | cut -d' ' -f1)
    if [[ $want == "$got" ]]; then echo "OK  $b $got"; else echo "MISMATCH $b expected $want got $got" >&2; rc=1; fi
done
exit "$rc"
