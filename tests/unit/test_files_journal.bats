#!/usr/bin/env bats
load helpers
setup() { svs_setup; T="$BATS_TEST_TMPDIR"; mkdir -p "$T/sys"; }

@test "install creates file with mode and journals creation" {
    echo new > "$T/src"
    cfg_install_file "$T/src" "$T/sys/a.conf" 0640 "$(id -un):$(id -gn)"
    [ "$(cat "$T/sys/a.conf")" = new ]
    [ "$(stat -c %a "$T/sys/a.conf")" = 640 ]
    bk_journal_list | grep -q "^created"$'\t'"$T/sys/a.conf"
}
@test "install backs up existing file and rollback restores it" {
    echo original > "$T/sys/b.conf"; chmod 600 "$T/sys/b.conf"
    echo changed > "$T/src"
    cfg_install_file "$T/src" "$T/sys/b.conf" 0644
    [ "$(cat "$T/sys/b.conf")" = changed ]
    echo created > "$T/src2"; cfg_install_file "$T/src2" "$T/sys/c.conf" 0644
    bk_rollback "$SVS_OP_ID"
    [ "$(cat "$T/sys/b.conf")" = original ]
    [ "$(stat -c %a "$T/sys/b.conf")" = 600 ]
    [ ! -e "$T/sys/c.conf" ]
}
@test "identical content is a no-op (idempotence)" {
    echo same > "$T/sys/d.conf"; echo same > "$T/src"
    cfg_install_file "$T/src" "$T/sys/d.conf" 0644
    run bk_journal_list
    [ -z "$output" ]
}
@test "dry-run writes nothing and shows a diff" {
    echo old > "$T/sys/e.conf"; echo new > "$T/src"
    SVS_DRY_RUN=1 run cfg_install_file "$T/src" "$T/sys/e.conf" 0644
    [ "$(cat "$T/sys/e.conf")" = old ]
    [[ $output == *"+new"* ]]
}
@test "journaled removal is reversible" {
    echo keep > "$T/sys/f.conf"
    cfg_remove_file "$T/sys/f.conf"; [ ! -e "$T/sys/f.conf" ]
    bk_rollback "$SVS_OP_ID"; [ "$(cat "$T/sys/f.conf")" = keep ]
}
@test "backup directory is private" {
    echo x > "$T/src"; cfg_install_file "$T/src" "$T/sys/g.conf" 0644
    [ "$(stat -c %a "$SVS_BACKUP_DIR/$SVS_OP_ID")" = 700 ]
}
@test "rollback rejects malformed operation ids" {
    run bk_rollback "../../etc"
    [ "$status" -ne 0 ]
}

@test "dry-run never prints secret content (private mode or key material)" {
    export SVS_DRY_RUN=1
    printf 'harmless\nline-secret-A\n' > "$BATS_TEST_TMPDIR/a.conf"
    run cfg_install_file "$BATS_TEST_TMPDIR/a.conf" "$BATS_TEST_TMPDIR/dest-a" 0600 root:root
    refute grep -q 'line-secret-A' <<< "$output"
    [[ $output == *"secret content not shown"* ]]
    printf -- '-----BEGIN PRIVATE KEY-----\nMIGHAgEAkeymaterial\n-----END PRIVATE KEY-----\n' > "$BATS_TEST_TMPDIR/k.pem"
    run cfg_install_file "$BATS_TEST_TMPDIR/k.pem" "$BATS_TEST_TMPDIR/dest-k" 0644 root:root
    refute grep -q 'MIGHAgEAkeymaterial' <<< "$output"
    printf 'public = yes\n' > "$BATS_TEST_TMPDIR/p.conf"
    run cfg_install_file "$BATS_TEST_TMPDIR/p.conf" "$BATS_TEST_TMPDIR/dest-p" 0644 root:root
    [[ $output == *"public = yes"* ]]
}
