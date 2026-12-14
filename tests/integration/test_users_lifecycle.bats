#!/usr/bin/env bats
# users module end to end (container only, root): create with an SSH certificate, log in to a
# real sshd restricted to AllowGroups svs-admins, lock (session killed, new logins refused),
# deletion refused while a credential is valid, revocation, deletion with an encrypted home
# archive; identity records are kept.

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "refusing to create accounts on a non-container host"
    export SVS_ROOT=/src SVS_QUIET=1 SVS_STATE=/var/lib/svs-users SVS_LOG_DIR=/tmp/svs-users-logs
    export SVS_BACKUP_DIR=/var/backups/svs-users SVS_ASSUME_YES=1
    W=/tmp/users; mkdir -p "$W" /run/sshd; chmod 711 "$W"
    lib sshca_init >/dev/null 2>&1
    age-keygen -o "$W/age.id" 2>/dev/null; age-keygen -y "$W/age.id" > "$W/age.pub"
    ssh-keygen -q -t ed25519 -N '' -f "$W/hostkey"
    cat > "$W/sshd_config" <<CFG
Port 2223
ListenAddress 127.0.0.1
HostKey $W/hostkey
TrustedUserCAKeys $(lib sshca_dir)/user_ca.pub
RevokedKeys $(lib sshca_dir)/krl
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowGroups svs-admins
UsePAM no
LogLevel VERBOSE
PidFile $W/sshd.pid
CFG
    /usr/sbin/sshd -f "$W/sshd_config" -E "$W/sshd.log"
    for _ in $(seq 50); do ss -ltnH 'sport = :2223' | grep -q . && break; sleep 0.1; done
}
teardown_file() { [ -f "$W/sshd.pid" ] && kill "$(cat "$W/sshd.pid")" 2>/dev/null || true; }

W=/tmp/users
lib() { bash -c 'source /src/src/core/bootstrap.sh; source /src/modules/users/module.sh; set +e; "$@"' _ "$@"; }
ssh_as() {  # ssh_as USER COMMAND (the client runs as root with the user's key and certificate)
    timeout 20 ssh -F /dev/null -p 2223 -i "$W/$1" -o CertificateFile="$W/$1-cert.pub" -o IdentitiesOnly=yes \
        -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o BatchMode=yes -o ConnectTimeout=5 \
        "$1@127.0.0.1" "$2"
}

@test "create: account in svs-admins, password field '*', certificate signed, login works" {
    ssh-keygen -q -t ed25519 -N '' -C opsuser -f "$W/opsuser"
    run lib users_create opsuser --ssh-pubkey "$W/opsuser.pub" --client-host laptop-7
    echo "$output"
    [ "$status" -eq 0 ]
    id -nG opsuser | tr ' ' '\n' | grep -qx svs-admins
    [ "$(getent shadow opsuser | cut -d: -f2)" = '*' ]
    [ "$(getent passwd opsuser | cut -d: -f7)" = /bin/bash ]
    cert=$(ls "$(lib sshca_dir)"/issued/opsuser/*-cert.pub)
    cp "$cert" "$W/opsuser-cert.pub"
    ssh-keygen -Lf "$W/opsuser-cert.pub" | grep -q 'Key ID: "opsuser@laptop-7"'
    run ssh_as opsuser 'echo LOGIN_OK'; echo "$output"; [[ $output == *LOGIN_OK* ]]
    run lib users_list; [[ $output == *opsuser*active*ssh:1* ]]
    # protections
    run lib users_create root; [ "$status" -ne 0 ]
    run lib users_lock daemon; [ "$status" -ne 0 ]
    run lib users_delete root; [ "$status" -ne 0 ]
    run lib users_create 'x;id'; [ "$status" -ne 0 ]
    run lib users_create other --ssh-pubkey "$W/opsuser"; [ "$status" -ne 0 ]    # private key refused
}

@test "lock: running session killed, new logins refused, credentials reported as still valid" {
    ssh_as opsuser 'sleep 300' &
    for _ in $(seq 40); do pgrep -u opsuser -x sleep >/dev/null && break; sleep 0.25; done
    pgrep -u opsuser >/dev/null
    run lib users_lock opsuser
    echo "$output"
    [ "$status" -eq 0 ]
    [[ $output == *"credentials of opsuser are still valid"* ]]
    # no live process left (zombies remain in a container whose PID 1 does not reap orphans)
    run bash -c "ps -u opsuser -o stat= | grep -v '^Z'"; [ "$status" -ne 0 ]
    [[ $(getent shadow opsuser | cut -d: -f2) == '!'* ]]
    [ "$(getent shadow opsuser | cut -d: -f8)" = 0 ]
    run ssh_as opsuser 'echo LOGIN_OK'; [[ $output != *LOGIN_OK* ]]
    run lib users_list; [[ $output == *opsuser*locked* ]]
}

@test "delete is refused while a credential is valid; allowed after revocation; home archived with age" {
    echo secret-notes > /home/opsuser/notes.txt
    run lib users_delete opsuser
    echo "$output"
    [ "$status" -eq 66 ]
    [[ $output == *"ssh certificate"* ]]
    id opsuser
    run bash -c 'source /src/src/core/bootstrap.sh; source /src/modules/users/module.sh; set +e; id_revoke_client opsuser'
    [ "$status" -eq 0 ]
    run env SVS_OP_ID=it-del SVS_CONFIRM_CRITICAL=it-del SVS_USERS_ARCHIVE_AGE_RECIPIENTS="$(cat "$W/age.pub")" \
        bash -c 'source /src/src/core/bootstrap.sh; source /src/modules/users/module.sh; set +e; users_delete opsuser'
    echo "$output"
    [ "$status" -eq 0 ]
    run id opsuser; [ "$status" -ne 0 ]
    [[ ! -d /home/opsuser ]]
    a=$(ls /var/backups/svs-users/users/opsuser-*.tar.gz.age)
    [ "$(stat -c %a "$a")" = 600 ]
    age -d -i "$W/age.id" "$a" | tar -xzOf - opsuser/notes.txt | grep -qx secret-notes
    # identity records kept for audit
    grep -q $'\topsuser\t' "$(lib sshca_dir)/issued.tsv"
    ssh-keygen -Qf "$(lib sshca_dir)/krl" "$W/opsuser-cert.pub" | grep -q REVOKED
}

@test "delete without confirmation of the operation id is refused" {
    useradd -m -G svs-admins tmpuser
    run env SVS_OP_ID=it-x SVS_CONFIRM_CRITICAL=wrong bash -c 'source /src/src/core/bootstrap.sh; source /src/modules/users/module.sh; set +e; users_delete tmpuser'
    [ "$status" -ne 0 ]
    id tmpuser
    userdel -r tmpuser
}
