#!/usr/bin/env bats
# Unit tests: openssh module rendering, validation and rollback script (no running sshd).
load helpers
setup() {
    svs_setup
    T=$BATS_TEST_TMPDIR
    export SVS_SSHD_CONFIG="$T/ssh/sshd_config" SVS_SSHD_DROPIN_DIR="$T/ssh/sshd_config.d" SVS_SSHD_SVS_DIR="$T/ssh/svs"
    export SVS_SSH_LISTEN=10.99.0.1
    mkdir -p "$T/ssh/sshd_config.d"
    ssh-keygen -q -t ed25519 -N '' -f "$T/ssh/hostkey"
    printf 'Include %s/*.conf\nHostKey %s\nUsePAM no\n' "$T/ssh/sshd_config.d" "$T/ssh/hostkey" > "$T/ssh/sshd_config"
    source "$SVS_ROOT/modules/openssh/module.sh"
    sshca_init >/dev/null 2>&1
}

@test "openssh: drop-in carries the hardened policy" {
    openssh_render "$T/out.conf" /etc/ssh/svs/user_ca.pub /etc/ssh/svs/revoked_keys.krl /etc/ssh/k-cert.pub yes
    c=$(cat "$T/out.conf")
    [[ $c == *$'\nListenAddress 10.99.0.1\n'* ]]
    [[ $c == *"PasswordAuthentication no"* && $c == *"KbdInteractiveAuthentication no"* ]]
    [[ $c == *"AuthenticationMethods publickey"* ]]
    [[ $c == *"PermitRootLogin no"* && $c == *"AllowGroups svs-admins"* ]]
    [[ $c == *"TrustedUserCAKeys /etc/ssh/svs/user_ca.pub"* && $c == *"RevokedKeys /etc/ssh/svs/revoked_keys.krl"* ]]
    [[ $c == *"HostCertificate /etc/ssh/k-cert.pub"* ]]
    [[ $c == *"LogLevel VERBOSE"* ]]
    [[ $c == *"AllowTcpForwarding no"* && $c == *"X11Forwarding no"* && $c == *"PermitTunnel no"* && $c == *"AllowAgentForwarding no"* ]]
    [[ $c == *"MaxAuthTries 3"* && $c == *"LoginGraceTime 30"* && $c == *"ClientAliveInterval 300"* ]]
    [[ $c != *"AuthorizedKeysFile none"* ]]
}

@test "openssh: algorithms are filtered against ssh -Q; post-quantum KEX first when supported" {
    openssh_render "$T/out.conf"
    kex=$(awk '$1 == "KexAlgorithms" {print $2}' "$T/out.conf")
    IFS=, read -r -a kl <<< "$kex"
    for a in "${kl[@]}"; do ssh -Q kex | grep -qxF "$a"; done
    if ssh -Q kex | grep -qx mlkem768x25519-sha256; then [[ $kex == mlkem768x25519-sha256,* ]]; fi
    [[ $kex != *sha1* && $kex != *nistp* ]]
    run _ossh_filter "curve25519-sha256,bogus-kex@example.com" kex
    [ "$output" = curve25519-sha256 ]
    grep -q '^Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com' "$T/out.conf"
    refute grep -qE 'cbc|hmac-sha1|hmac-md5' "$T/out.conf"
}

@test "openssh: listen address derives from the VPN; public exposure needs explicit opt-in" {
    unset SVS_SSH_LISTEN
    run _ossh_listen_address; [ "$output" = 10.99.0.1 ]
    SVS_VPN_TYPE=wireguard run _ossh_listen_address; [ "$output" = 10.98.0.1 ]
    SVS_VPN_TYPE=none run _ossh_listen_address; [ "$status" -ne 0 ]
    SVS_SSH_LISTEN=any run _ossh_listen_address; [ "$status" -ne 0 ]
    SVS_SSH_LISTEN=any SVS_ALLOW_PUBLIC_SSH=1 run _ossh_listen_address; [ "$status" -eq 0 ] && [ -z "$output" ]
    SVS_SSH_LISTEN='10.0.0.1;x' run _ossh_listen_address; [ "$status" -ne 0 ]
}

@test "openssh: insecure or malformed settings are refused" {
    SVS_SSH_PASSWORD_AUTH=yes run openssh_render "$T/o"; [ "$status" -ne 0 ]
    SVS_SSH_PERMIT_ROOT_LOGIN=yes run openssh_render "$T/o"; [ "$status" -ne 0 ]
    SVS_SSH_ALLOW_GROUPS='svs-admins,root' run openssh_render "$T/o"; [ "$status" -ne 0 ]
    SVS_SSH_PORT=70000 run openssh_render "$T/o"; [ "$status" -ne 0 ]
    SVS_SSH_X11_FORWARDING=maybe run openssh_render "$T/o"; [ "$status" -ne 0 ]
    SVS_SSH_EXTRA_LISTEN='1.2.3.4 5.6.7.8' run openssh_render "$T/o"; [ "$status" -ne 0 ]
}

@test "openssh: certificate-only mode disables authorized_keys" {
    SVS_SSH_DISABLE_AUTHORIZED_KEYS=yes openssh_render "$T/o"
    grep -qx 'AuthorizedKeysFile none' "$T/o"
}

@test "openssh: Include detection on the main configuration" {
    _ossh_has_include
    printf 'HostKey %s\n' "$T/ssh/hostkey" > "$T/ssh/sshd_config"
    refute _ossh_has_include
    printf 'include /elsewhere/*.conf\n' > "$T/ssh/sshd_config"
    refute _ossh_has_include
}

@test "openssh: candidate validated with sshd -t / sshd -T in a copy of the tree; an earlier drop-in that wins is detected" {
    cp "$(sshca_dir)/user_ca.pub" "$T/ca.pub"; cp "$(sshca_dir)/krl" "$T/krl"
    openssh_render "$T/cand.conf" "$T/ca.pub" "$T/krl" "$T/none" no
    main=$(_ossh_validation_tree "$T/tree" "$T/cand.conf")
    [[ -f $T/tree/dropin/10-svs.conf ]]
    grep -q "Include $T/tree/dropin/\*.conf" "$main"
    /usr/sbin/sshd -t -f "$main"
    _ossh_effective "$main" tester 10.99.0.1 > "$T/eff"
    EFF_USER_CA="$T/ca.pub" EFF_KRL="$T/krl" _ossh_check_effective "$T/eff"
    # a pre-existing 05-*.conf is read first: sshd keeps its value -> must be detected
    printf 'PasswordAuthentication yes\n' > "$T/ssh/sshd_config.d/05-cloud.conf"
    main=$(_ossh_validation_tree "$T/tree2" "$T/cand.conf")
    _ossh_effective "$main" tester 10.99.0.1 > "$T/eff2"
    EFF_USER_CA="$T/ca.pub" EFF_KRL="$T/krl" run _ossh_check_effective "$T/eff2"
    [ "$status" -ne 0 ]
    # a syntactically broken candidate is rejected by sshd -t
    printf 'NoSuchKeyword yes\n' >> "$T/cand.conf"
    main=$(_ossh_validation_tree "$T/tree3" "$T/cand.conf")
    run /usr/sbin/sshd -t -f "$main"; [ "$status" -ne 0 ]
}

@test "openssh: snapshot records existing files and absent ones" {
    p="$T/p2"; echo x > "$T/x"
    _ossh_snapshot "$p" "$T/x" "$T/absent"
    [ "$(sed -n 1p "$p/files.tsv")" = "$T/x"$'\t'"$p/snap/1" ]
    [ "$(sed -n 2p "$p/files.tsv")" = "$T/absent"$'\t-' ]
    cmp "$T/x" "$p/snap/1"
}

@test "openssh: rollback script restores snapshots, removes new files, reloads, and honours commit" {
    p="$T/pending"; mkdir -p "$p"
    echo new > "$T/a"; echo created > "$T/b"
    # state before the change: a = "old", b absent
    mkdir -p "$p/snap"; echo old > "$p/snap/1"
    printf '%s\t%s\n%s\t-\n' "$T/a" "$p/snap/1" "$T/b" > "$p/files.tsv"
    bash -c 'trap "echo hup >> '"$T"'/hup" HUP; echo $$ > '"$T"'/pid; while :; do sleep 0.1; done' &
    for _ in $(seq 20); do [[ -s $T/pid ]] && break; sleep 0.1; done
    echo "pid $T/pid" > "$p/reload"; echo 65000 > "$p/port"
    touch "$p/committed"
    bash "$SVS_ROOT/modules/openssh/rollback.sh" "$p" 0
    [ "$(cat "$T/a")" = new ] && [[ -f $T/b ]] && [[ ! -f $p/rolledback ]]
    rm "$p/committed"
    run bash "$SVS_ROOT/modules/openssh/rollback.sh" "$p" 0
    [ "$(cat "$T/a")" = old ]
    [[ ! -e $T/b ]]
    [[ -f $p/rolledback ]]
    for _ in $(seq 20); do [[ -s $T/hup ]] && break; sleep 0.1; done
    grep -q hup "$T/hup"
    kill "$(cat "$T/pid")"
    run bash "$SVS_ROOT/modules/openssh/rollback.sh" "$T/nonexistent" 0; [ "$status" -eq 64 ]
    run bash "$SVS_ROOT/modules/openssh/rollback.sh" "$p" abc; [ "$status" -eq 64 ]
}
