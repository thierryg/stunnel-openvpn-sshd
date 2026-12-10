#!/usr/bin/env bats
load helpers
setup() { svs_setup; }

@test "defaults are loaded and environment overrides them" {
    [ "$(cfg_get STUNNEL_ACCEPT_PORT)" = 443 ]
    SVS_STUNNEL_ACCEPT_PORT=8443 run cfg_get STUNNEL_ACCEPT_PORT
    [ "$output" = 8443 ]
}
@test "inline comments are stripped, quotes removed" {
    [ "$(cfg_get INSTALL_MODE)" = server ]
    [ "$(cfg_get EXTERNAL_INTERFACE)" = "" ]
    [[ "$(cfg_get REPO_REDHAT_OPENVPN)" == EPEL* ]]
}
@test "site configuration overrides defaults" {
    mkdir -p "$SVS_ETC"; echo 'STUNNEL_ACCEPT_PORT=4443' > "$SVS_ETC/stunnel.conf"
    cfg_load stunnel.conf
    [ "$(cfg_get STUNNEL_ACCEPT_PORT)" = 4443 ]
}
@test "command substitution in configuration is refused" {
    f="$BATS_TEST_TMPDIR/bad.conf"; echo 'X=$(id)' > "$f"
    run _cfg_parse "$f"; [ "$status" -ne 0 ]
}
@test "non KEY=value lines are refused" {
    f="$BATS_TEST_TMPDIR/bad2.conf"; echo 'rm -rf /' > "$f"
    run _cfg_parse "$f"; [ "$status" -ne 0 ]
}
@test "non-interactive confirm refuses without --yes, accepts with it" {
    run confirm "go?" < /dev/null; [ "$status" -ne 0 ]
    SVS_ASSUME_YES=1 run confirm "go?" < /dev/null; [ "$status" -eq 0 ]
}
@test "critical confirm requires the operation id even with --yes" {
    SVS_ASSUME_YES=1 run confirm_critical "ssh?" < /dev/null; [ "$status" -ne 0 ]
    SVS_ASSUME_YES=1 SVS_CONFIRM_CRITICAL="$SVS_OP_ID" run confirm_critical "ssh?" < /dev/null; [ "$status" -eq 0 ]
}
