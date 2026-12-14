#!/usr/bin/env bats
# Unit tests: users module protections and credential detection (no account is modified).
load helpers
setup() {
    svs_setup
    T=$BATS_TEST_TMPDIR
    source "$SVS_ROOT/modules/users/module.sh"
}

@test "users: root, system accounts and invalid names are protected" {
    run _users_check_target root; [ "$status" -ne 0 ]
    run _users_check_target daemon; [ "$status" -ne 0 ]          # uid 1
    run _users_check_target nobody; [ "$status" -ne 0 ]          # uid 65534
    run _users_check_target 'Bad;Name'; [ "$status" -ne 0 ]
    run _users_check_target '-rf'; [ "$status" -ne 0 ]
    run _users_check_target no-such-user-xyz; [ "$status" -ne 0 ]
    _users_check_target no-such-user-xyz 0                       # allowed for creation
    _users_check_target tester                                   # uid >= 1000
    SVS_USERS_MIN_UID=500 run _users_check_target tester; [ "$status" -ne 0 ]
}

@test "users: active credentials are detected per layer and disappear after revocation" {
    pki_init >/dev/null 2>&1; sshca_init >/dev/null 2>&1; wg_server_init >/dev/null 2>&1
    [ -z "$(_users_active_credentials carol)" ]
    pki_issue carol openvpn_client >/dev/null 2>&1
    ssh-keygen -q -t ed25519 -N '' -f "$T/carol"
    sshca_sign_user carol "$T/carol.pub" >/dev/null 2>&1
    wg_peer_create carol >/dev/null 2>&1
    out=$(_users_active_credentials carol)
    [[ $out == *"x509 serial"* && $out == *"ssh certificate"* && $out == *"wireguard peer carol"* ]]
    pki_revoke carol >/dev/null 2>&1
    sshca_revoke carol >/dev/null 2>&1
    wg_peer_revoke carol >/dev/null 2>&1
    [ -z "$(_users_active_credentials carol)" ]
}

@test "users: expired SSH certificates do not count as valid" {
    sshca_init >/dev/null 2>&1
    ssh-keygen -q -t ed25519 -N '' -f "$T/dave"
    cert=$(sshca_sign_user dave "$T/dave.pub" dave 20200101:20200102 2>/dev/null)
    [[ -f $cert ]]
    [ -z "$(_users_active_credentials dave)" ]
}

@test "users: account changes require root" {
    [ "$(id -u)" -ne 0 ] || skip "running as root"
    run users_create eve; [ "$status" -eq 77 ]
    run users_delete tester; [ "$status" -eq 77 ]
    run users_lock tester; [ "$status" -eq 77 ]
}

@test "users: invalid age recipient is refused before anything is archived" {
    mkdir -p "$T/home/x"
    SVS_USERS_ARCHIVE_AGE_RECIPIENTS='age1notakey' run _users_archive_home x "$T/home/x"
    [ "$status" -ne 0 ]
    [ -z "$(ls "$SVS_BACKUP_DIR/users" 2>/dev/null)" ]
}

@test "users: home archive (unencrypted fallback 0600, age when recipients are set)" {
    mkdir -p "$T/home/x"; echo data > "$T/home/x/file"
    out=$(_users_archive_home x "$T/home/x" 2>/dev/null)
    [ "$(stat -c %a "$out")" = 600 ]
    tar -tzf "$out" | grep -qx 'x/file'
    age-keygen -o "$T/id" 2>/dev/null
    rcp=$(age-keygen -y "$T/id")
    out=$(SVS_USERS_ARCHIVE_AGE_RECIPIENTS="$rcp" _users_archive_home x "$T/home/x")
    [[ $out == *.tar.gz.age ]]
    [ "$(stat -c %a "$out")" = 600 ]
    refute tar -tzf "$out" 2>/dev/null
    age -d -i "$T/id" "$out" | tar -tzf - | grep -qx 'x/file'
}
