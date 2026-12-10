#!/usr/bin/env bats
load helpers
setup() { svs_setup; }

@test "PEM private keys are redacted" {
    s=$'before -----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY----- after'
    run log_redact "$s"
    [[ $output != *MIIabc* ]]; [[ $output == *REDACTED-PEM* ]]; [[ $output == *after* ]]
}
@test "key/password/token values are redacted" {
    run log_redact 'password=hunter2 api_token: abc123 PrivateKey = xyz user=alice'
    [[ $output != *hunter2* && $output != *abc123* && $output != *xyz* ]]
    [[ $output == *user=alice* ]]
}
@test "WireGuard base64 keys are redacted" {
    run log_redact 'peer yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk= added'
    [[ $output != *yAnz5TF* ]]; [[ $output == *added* ]]
}
@test "log file is created 0600 in a 0700 directory and contains logfmt" {
    log_info "hello world" "k=v"
    [ "$(stat -c %a "$SVS_LOG_DIR")" = 700 ]
    [ "$(stat -c %a "$SVS_LOG_DIR/svs.log")" = 600 ]
    grep -q 'level=INFO .*op=test-.* msg="hello world" k=v' "$SVS_LOG_DIR/svs.log"
}
@test "secrets passed as fields never reach the log file" {
    log_info "set" "psk=SuperSecret"
    refute grep -q SuperSecret "$SVS_LOG_DIR/svs.log"
}
@test "post-check report counts failures" {
    pc_begin demo; pc_ok "a"; pc_warn "b" "cause" "diag"
    run pc_end; [ "$status" -eq 0 ]
    pc_begin demo2; pc_fail "c" "cause" "diag"
    run pc_end; [ "$status" -eq 1 ]
    f=$(report_write "Test"); grep -q '\[FAIL\] c' "$f"; [ "$(stat -c %a "$f")" = 600 ]
}
@test "rotation keeps numbered files" {
    head -c 2000 /dev/zero > "$SVS_LOG_DIR/svs.log"
    log_rotate 1000 3
    [ -f "$SVS_LOG_DIR/svs.log.1" ]; [ ! -s "$SVS_LOG_DIR/svs.log" ]
}
