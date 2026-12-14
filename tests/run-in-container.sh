#!/usr/bin/env bash
# tests/run-in-container.sh — run a test command inside the disposable test image.
# The repository is copied with docker cp (bind mounts are not assumed to work).
# Usage: tests/run-in-container.sh [--root] [--privileged-net] -- <command...>
#   default user: unprivileged "tester"; --root runs as root inside the container;
#   --privileged-net adds NET_ADMIN/NET_RAW and /dev/net/tun for network tests.
#   --netns additionally allows network namespaces inside the container (CAP_SYS_ADMIN,
#     AppArmor and masked system paths relaxed). Opt-in only: a test running with it must
#     write namespaced settings only (net.*), never host-global sysctls.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${SVS_TEST_IMAGE:-svs-test:trixie}"
user=tester extra=()
while (($#)); do
    case "$1" in
        --root) user=root ;;
        --privileged-net) extra+=(--cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun) ;;
        --netns) extra+=(--cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun --cap-add SYS_ADMIN
                         --security-opt apparmor=unconfined --security-opt systempaths=unconfined) ;;
        --) shift; break ;;
        *) echo "unknown option $1" >&2; exit 64 ;;
    esac
    shift
done
(($#)) || set -- bats -r tests/unit
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" -f "$ROOT/tests/container/Dockerfile" "$ROOT/tests/container" >/dev/null
name="svs-test-$$-$RANDOM"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker create --name "$name" "${extra[@]+"${extra[@]}"}" "$IMAGE" sleep infinity >/dev/null
docker start "$name" >/dev/null
tar -C "$ROOT" --exclude=./logs --exclude=./.git -cf - . | docker exec -i "$name" tar -C /src -xf -
docker exec "$name" chown -R tester:tester /src
docker exec -u "$user" -w /src "$name" "$@"
