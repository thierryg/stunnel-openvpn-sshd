#!/usr/bin/env bash
# third_party/udp-over-tcp/build.sh — rebuild Mullvad's tcp2udp/udp2tcp from the pinned tag
# with ./Dockerfile and compare with MANIFEST. Binaries land in ./bin (gitignored).
# The build image is tagged svs-uot-build:<tag> (kept for cache; remove it with docker rmi).
# Rust builds are not guaranteed bit-for-bit reproducible across toolchains: a hash
# mismatch is reported, never ignored.
set -Eeuo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
m() { sed -n "s/^$1=//p" "$here/MANIFEST"; }
img="svs-uot-build:$(m UOT_TAG)" name="svs-uot-build-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker build -q -t "$img" \
    --build-arg UOT_REPO="$(m UOT_REPO)" --build-arg UOT_TAG="$(m UOT_TAG)" \
    --build-arg UOT_COMMIT="$(m UOT_COMMIT)" --build-arg UOT_CARGO_LOCK_SHA256="$(m UOT_CARGO_LOCK_SHA256)" \
    "$here" >/dev/null
docker create --name "$name" "$img" true >/dev/null
mkdir -p "$here/bin"
docker cp "$name:/src/target/release/tcp2udp" "$here/bin/"
docker cp "$name:/src/target/release/udp2tcp" "$here/bin/"
rc=0
for b in tcp2udp udp2tcp; do
    want=$(m "UOT_${b^^}_SHA256"); got=$(sha256sum "$here/bin/$b" | cut -d' ' -f1)
    if [[ $want == "$got" ]]; then echo "OK  $b $got"; else echo "MISMATCH $b expected $want got $got" >&2; rc=1; fi
done
exit "$rc"
