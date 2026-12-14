#!/usr/bin/env bats
# certificates module through the CLI (container, root): install schedules the CRL refresh
# (cron on this non-systemd container), --refresh-crl extends the CRL, uninstall removes the
# schedule but never the PKI; rendered systemd units pass systemd-analyze verify.

load ../unit/helpers

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "container only"
}

setup() {
    export SVS_ROOT=/src SVS_QUIET=1 SVS_STATE=/var/lib/svs-certtest SVS_LOG_DIR=/tmp/svs-certtest-logs SVS_ETC=/tmp/svs-certtest-etc
    B=/src/bin
}

@test "install via configure.sh: authorities created, CRL refresh scheduled, post-checks pass" {
    run "$B/configure.sh" --module certificates --yes
    [ "$status" -eq 0 ]
    [ -s "$SVS_STATE/pki/crl-bundle.pem" ]
    [ -f /etc/cron.d/svs-crl-refresh ]
    grep -q -- '--refresh-crl' /etc/cron.d/svs-crl-refresh
    grep -q "SVS_STATE=$SVS_STATE" /etc/cron.d/svs-crl-refresh
    [[ $output == *"CRL refresh cron job present"* ]]
    refute grep -q "^\[FAIL\]" <<< "$output"
    grep -q '^certificates ' "$SVS_STATE/installed-modules"
}

@test "--refresh-crl issues a new CRL (higher CRL number)" {
    n1=$(openssl crl -in "$SVS_STATE/pki/issuing/crl.pem" -noout -crlnumber | cut -d= -f2)
    sleep 1
    run "$B/configure.sh" --refresh-crl
    [ "$status" -eq 0 ]
    n2=$(openssl crl -in "$SVS_STATE/pki/issuing/crl.pem" -noout -crlnumber | cut -d= -f2)
    [ "$((n2))" -gt "$((n1))" ]
}

@test "rendered systemd units are valid" {
    command -v systemd-analyze >/dev/null || skip "systemd-analyze not installed"
    d=$(mktemp -d)
    bash -c "source /src/src/core/bootstrap.sh; source /src/modules/certificates/module.sh; set +e
             SVS_DOC_DIR=/src/docs PKI_CRL_DAYS=30 tpl_render /src/templates/certificates/svs-crl-refresh.service.tpl $d/svs-crl-refresh.service SVS_STATE SVS_ROOT SVS_DOC_DIR PKI_CRL_DAYS
             SVS_DOC_DIR=/src/docs PKI_CRL_DAYS=30 tpl_render /src/templates/certificates/svs-crl-refresh.timer.tpl $d/svs-crl-refresh.timer SVS_STATE SVS_ROOT SVS_DOC_DIR PKI_CRL_DAYS"
    run systemd-analyze verify "$d/svs-crl-refresh.service" "$d/svs-crl-refresh.timer"
    refute grep -q 'svs-crl-refresh' <<< "$output"
}

@test "uninstall removes the schedule, keeps the PKI, and is journaled" {
    run env SVS_OP_ID=cert-uninstall "$B/uninstall.sh" --module certificates --yes
    [ "$status" -eq 0 ]
    [ ! -e /etc/cron.d/svs-crl-refresh ]
    [ -s "$SVS_STATE/pki/issuing/private/ca.key" ]
    run "$B/restore.sh" --rollback cert-uninstall --yes
    [ "$status" -eq 0 ]
    [ -f /etc/cron.d/svs-crl-refresh ]
}
