#!/usr/bin/env bash
# src/core/bootstrap.sh — single entry point sourced by every executable.
#
# Responsibilities: strict mode, repository/runtime paths, operation id,
# loading of the libraries, traps for cleanup and error reporting.
# Usage (from bin/*.sh):
#   SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
#   # shellcheck source=src/core/bootstrap.sh
#   source "$SVS_ROOT/src/core/bootstrap.sh"
#
# All runtime paths can be overridden by the environment (tests use this to
# run without root and without touching /etc).

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true

if ((BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4))); then
    echo "stunnel-vpn-ssh requires bash >= 4.4 (found $BASH_VERSION)" >&2
    exit 64
fi

[[ -n ${SVS_BOOTSTRAPPED:-} ]] && return 0
SVS_BOOTSTRAPPED=1

: "${SVS_ROOT:?SVS_ROOT must be set before sourcing bootstrap.sh}"
SVS_VERSION="$(cat "$SVS_ROOT/VERSION" 2>/dev/null || echo 0.0.0-dev)"
: "${SVS_ETC:=/etc/stunnel-vpn-ssh}"
: "${SVS_STATE:=/var/lib/stunnel-vpn-ssh}"
: "${SVS_BACKUP_DIR:=/var/backups/stunnel-vpn-ssh}"
: "${SVS_LOG_DIR:=$SVS_ROOT/logs}"
: "${SVS_DRY_RUN:=0}"
: "${SVS_ASSUME_YES:=0}"
SVS_LOG_LEVEL_SET="${SVS_LOG_LEVEL:+1}"   # environment wins over config files
: "${SVS_LOG_LEVEL:=INFO}"
: "${SVS_SYSROOT:=}"          # prefix for system paths in tests (e.g. a fake /etc)
SVS_OP_ID="${SVS_OP_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
export SVS_ROOT SVS_VERSION SVS_ETC SVS_STATE SVS_BACKUP_DIR SVS_LOG_DIR \
       SVS_DRY_RUN SVS_ASSUME_YES SVS_LOG_LEVEL SVS_SYSROOT SVS_OP_ID

# Exit codes used across the project
# shellcheck disable=SC2034 # used by sourcing scripts
readonly SVS_E_USAGE=64 SVS_E_UNSUPPORTED=65 SVS_E_PRECHECK=66 SVS_E_VALIDATION=67 \
         SVS_E_APPLY=68 SVS_E_POSTCHECK=69 SVS_E_ROLLEDBACK=70 SVS_E_ABORTED=71 SVS_E_PRIV=77

# shellcheck source=src/logging/log.sh
source "$SVS_ROOT/src/logging/log.sh"
# shellcheck source=src/logging/report.sh
source "$SVS_ROOT/src/logging/report.sh"
# shellcheck source=src/validation/validate.sh
source "$SVS_ROOT/src/validation/validate.sh"
# shellcheck source=src/common/tmp.sh
source "$SVS_ROOT/src/common/tmp.sh"
# shellcheck source=src/common/template.sh
source "$SVS_ROOT/src/common/template.sh"
# shellcheck source=src/common/files.sh
source "$SVS_ROOT/src/common/files.sh"
# shellcheck source=src/common/confirm.sh
source "$SVS_ROOT/src/common/confirm.sh"
# shellcheck source=src/common/config.sh
source "$SVS_ROOT/src/common/config.sh"
# shellcheck source=src/package/os.sh
source "$SVS_ROOT/src/package/os.sh"
# shellcheck source=src/package/pkg.sh
source "$SVS_ROOT/src/package/pkg.sh"
# shellcheck source=src/service/svc.sh
source "$SVS_ROOT/src/service/svc.sh"
# shellcheck source=src/networking/net.sh
source "$SVS_ROOT/src/networking/net.sh"
# shellcheck source=src/firewall/fw.sh
source "$SVS_ROOT/src/firewall/fw.sh"
# shellcheck source=src/core/modules.sh
source "$SVS_ROOT/src/core/modules.sh"
# shellcheck source=src/core/inspect.sh
source "$SVS_ROOT/src/core/inspect.sh"
# shellcheck source=src/core/state.sh
source "$SVS_ROOT/src/core/state.sh"

cfg_load defaults.conf distributions.conf vpn.conf stunnel.conf ssh.conf firewall.conf logging.conf accesstrail.conf pki.conf wireguard.conf users.conf security.conf install.conf
# install.conf: written by bin/install.sh in $SVS_ETC (architecture choices), loaded last
if [[ -n ${SVS_CFG[LOG_LEVEL]:-} && -z $SVS_LOG_LEVEL_SET ]]; then SVS_LOG_LEVEL="${SVS_CFG[LOG_LEVEL]}"; fi

_svs_on_err() {
    local rc=$? line=${BASH_LINENO[0]} cmd=${BASH_COMMAND}
    log_error "command failed" "rc=$rc" "line=$line" "src=${BASH_SOURCE[1]:-?}" "cmd=$(log_redact "$cmd")"
}
_svs_on_exit() {
    local rc=$?
    tmp_cleanup
    exit "$rc"
}
_svs_on_signal() {
    log_warn "interrupted by signal" "signal=$1"
    exit "$SVS_E_ABORTED"
}
trap _svs_on_err ERR
trap _svs_on_exit EXIT
trap '_svs_on_signal INT' INT
trap '_svs_on_signal TERM' TERM

# require_root — abort unless running as root (or SVS_SYSROOT test mode)
require_root() {
    if [[ -n $SVS_SYSROOT ]]; then return 0; fi
    if [[ $(id -u) -ne 0 ]]; then
        log_error "this operation requires root privileges"
        exit "$SVS_E_PRIV"
    fi
}

# sysroot PATH — map an absolute system path into the test sysroot
sysroot() { printf '%s%s' "$SVS_SYSROOT" "$1"; }
