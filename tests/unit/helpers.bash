# tests/unit/helpers.bash — common setup for bats unit tests.
# Every test gets private SVS_* directories under BATS_TEST_TMPDIR, so nothing
# outside the test sandbox is written. bootstrap.sh is sourced in the test shell.
svs_setup() {
    export SVS_ROOT="$BATS_TEST_DIRNAME/../.."
    export SVS_ETC="$BATS_TEST_TMPDIR/etc" SVS_STATE="$BATS_TEST_TMPDIR/state"
    export SVS_BACKUP_DIR="$BATS_TEST_TMPDIR/backup" SVS_LOG_DIR="$BATS_TEST_TMPDIR/logs"
    export SVS_QUIET=1 SVS_DRY_RUN=0 SVS_OP_ID="test-$BATS_TEST_NUMBER"
    unset SVS_BOOTSTRAPPED
    # bootstrap.sh installs its own EXIT trap: keep the one bats relies on (skip, teardown)
    local bats_exit_trap
    bats_exit_trap=$(trap -p EXIT)
    # shellcheck source=src/core/bootstrap.sh
    source "$SVS_ROOT/src/core/bootstrap.sh"
    # bats manages errexit and traps itself
    set +eEu; trap - ERR INT TERM
    if [[ -n $bats_exit_trap ]]; then eval "$bats_exit_trap"; else trap - EXIT; fi
}

# refute CMD... — fail the test if CMD succeeds (a bare "! cmd" does not fail a bats test)
refute() {
    if "$@"; then echo "unexpectedly succeeded: $*" >&2; return 1; fi
    return 0
}
