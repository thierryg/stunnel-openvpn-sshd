#!/usr/bin/env bats
# Lifecycle CLIs (container only): encrypted backup → tamper detection → restore with
# journal → rollback of the restore; healthcheck exit codes; install.sh argument guards
# (Architecture B gate, missing public address); uninstall with nothing installed.

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "container only"
}

setup() {
    export SVS_ROOT=/src SVS_QUIET=1
    export SVS_ETC=/tmp/lc/etc SVS_STATE=/tmp/lc/state SVS_BACKUP_DIR=/tmp/lc/backup SVS_LOG_DIR=/tmp/lc/logs
    mkdir -p /tmp/lc
    B=/src/bin
}

@test "backup refuses to run without encryption choice and plaintext without acknowledgement" {
    run "$B/backup.sh"
    [ "$status" -eq 64 ]
    run "$B/backup.sh" --plaintext
    [ "$status" -eq 64 ]
    [[ $output == *"private keys"* ]]
}

@test "encrypted backup, tamper detection, restore, rollback of the restore" {
    rm -rf /tmp/lc; mkdir -p "$SVS_ETC" "$SVS_STATE/pki"; chmod 700 "$SVS_STATE"
    echo "SITE=1" > "$SVS_ETC/site.conf"
    printf 'secret-key-material\n' > "$SVS_STATE/pki/fake.key"; chmod 600 "$SVS_STATE/pki/fake.key"
    age-keygen -o /tmp/lc/id.txt 2>/dev/null
    rcpt=$(grep -o 'age1[0-9a-z]*' /tmp/lc/id.txt)

    run "$B/backup.sh" --encrypted --recipient "$rcpt" --output /tmp/lc/out
    [ "$status" -eq 0 ]
    a=$(ls /tmp/lc/out/*.tar.age)
    [ "$(stat -c %a "$a")" = 600 ]
    head -c 21 "$a" | grep -q 'age-encryption.org/v1'
    if grep -aq 'secret-key-material' "$a"; then false; fi

    # local change, then restore brings back the backed-up content
    echo "SITE=2" > "$SVS_ETC/site.conf"
    run env SVS_OP_ID=restore-1 "$B/restore.sh" --file "$a" --identity /tmp/lc/id.txt --yes
    [ "$status" -eq 0 ]
    grep -q 'SITE=1' "$SVS_ETC/site.conf"

    # the restore itself is journaled and can be rolled back
    run "$B/restore.sh" --rollback restore-1 --yes
    [ "$status" -eq 0 ]
    grep -q 'SITE=2' "$SVS_ETC/site.conf"

    # a modified archive is rejected by its checksum
    cp "$a" /tmp/lc/bad.tar.age; cp "$a.sha256" /tmp/lc/bad.tar.age.sha256
    printf 'X' | dd of=/tmp/lc/bad.tar.age bs=1 seek=200 conv=notrunc 2>/dev/null
    run "$B/restore.sh" --file /tmp/lc/bad.tar.age --identity /tmp/lc/id.txt --yes
    [ "$status" -ne 0 ]
    [[ $output == *"checksum mismatch"* ]]
}

@test "restore rejects archives with absolute or traversal paths" {
    mkdir -p /tmp/lc/evil && cd /tmp/lc/evil && echo x > f
    tar -cf /tmp/lc/evil.tar --transform 's|^f|../../etc/evil|' f
    run "$B/restore.sh" --file /tmp/lc/evil.tar --yes
    [ "$status" -ne 0 ]
    [[ $output == *"unsafe paths"* ]]
    [ ! -e /etc/evil ]
}

@test "install.sh guards: Architecture B gate, public address, bad arguments" {
    run "$B/install.sh" --mode server --vpn wireguard --enable-stunnel --public-address vpn.example.org --plan
    [ "$status" -eq 65 ]
    [[ $output == *"--allow-experimental"* ]]
    run "$B/install.sh" --mode server --vpn openvpn --plan
    [ "$status" -eq 64 ]
    run "$B/install.sh" --mode server --vpn ipsec --plan
    [ "$status" -eq 64 ]
    run "$B/install.sh" --mode server --vpn none --enable-stunnel --plan
    [ "$status" -eq 64 ]
    run "$B/install.sh" --mode server --vpn openvpn --public-address 'bad;name' --plan
    [ "$status" -eq 64 ]
}

@test "healthcheck and uninstall with nothing installed" {
    rm -rf "$SVS_STATE"
    run "$B/uninstall.sh" --yes
    [ "$status" -eq 0 ]
    [[ $output == *"Nothing installed"* ]]
    run "$B/healthcheck.sh" --all
    [[ $status -le 1 ]]
    [[ $output == *"Summary:"* ]]
}

@test "text UI navigates and returns without changing anything" {
    run bash -c 'printf "6\n\n\n" | SVS_UI=text /src/ui/main-menu.sh'
    [ "$status" -eq 0 ]
    [[ $output == *"Services"* ]]
}
