#!/usr/bin/env bats
# firewalld and UFW inside the container: no D-Bus/systemd, so neither daemon runs.
# What IS tested for real: rendering validated by firewall-offline-cmd (against a private copy
# of /etc/firewalld) and by "ufw --dry-run"; apply/save/restore/remove on the PERMANENT
# configuration (firewall-offline-cmd) and on UFW's rule files (ufw inactive). What is NOT
# tested: enforcement by a running firewalld/ufw (stated in docs/security/firewall.md).

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "refusing to change firewall configuration outside a container"
}

setup() {
    export SVS_ROOT=/src SVS_QUIET=1 SVS_STATE=/tmp/svsoff/state SVS_ETC=/tmp/svsoff/etc SVS_LOG_DIR=/tmp/svsoff/logs
    export SVS_BACKUP_DIR=/tmp/svsoff/backup SVS_INIT=none SVS_EXTERNAL_INTERFACE=eth0
    export SVS_FW_MANAGEMENT_CIDRS=192.0.2.0/24 SVS_FW_CLIENT_SOURCE_CIDRS=203.0.113.0/24 SVS_FW_VPN_ROUTES=10.20.0.0/16
    mkdir -p /tmp/svsoff/state/firewall
    printf 'allow tcp 8443 from 198.51.100.7\ndeny from 198.51.100.0/24\n' > /tmp/svsoff/custom.rules
    export SVS_FW_CUSTOM_RULES=/tmp/svsoff/custom.rules
}

teardown() { rm -rf /tmp/svsoff; }

# libsh SCRIPT [ARGS...] — run a test-defined script with the framework loaded
libsh() { local s="$1"; shift; bash -c "source /src/src/core/bootstrap.sh; source /src/modules/firewall/module.sh; set +e; $s" _ "$@"; }

roundtrip() {  # roundtrip BACKEND PROFILE — render + validate with the real tool
    libsh 'fw_backend_load "$1" && "fw_$1_render" "$2" /tmp/svsoff/r && "fw_$1_validate" /tmp/svsoff/r' "$1" "$2"
}

@test "firewalld: every profile validated by firewall-offline-cmd" {
    command -v firewall-offline-cmd >/dev/null || skip "firewalld not installed"
    for p in minimal standard strict high custom; do
        run roundtrip firewalld "$p"
        echo "$p: $output" >&3
        [ "$status" -eq 0 ]
    done
    SVS_FW_NAT=yes SVS_FW_NAT_OUT_INTERFACE=eth0 run roundtrip firewalld standard
    [ "$status" -eq 0 ]
}

@test "firewalld: an invalid rendered command is rejected (validation is real)" {
    command -v firewall-offline-cmd >/dev/null || skip "firewalld not installed"
    printf -- '--zone=svs\t--add-port=99999/tcp\n' > /tmp/svsoff/bad
    run libsh 'fw_backend_load firewalld && fw_firewalld_validate /tmp/svsoff/bad'
    [ "$status" -eq 1 ]
    [[ $output == *"firewalld command failed"* ]]
    printf -- '--zone=public\t--remove-service=ssh\n' > /tmp/svsoff/bad
    run libsh 'fw_backend_load firewalld && fw_firewalld_validate /tmp/svsoff/bad'
    [ "$status" -eq 1 ]
    [[ $output == *"refused option"* ]]
}

@test "firewalld (permanent, offline): apply, restore, remove only touch svs objects" {
    command -v firewall-offline-cmd >/dev/null || skip "firewalld not installed"
    cp -a /etc/firewalld /tmp/svsoff/firewalld.orig
    run libsh '
        fw_backend_load firewalld && fw_prepare standard && fw_firewalld_render standard /tmp/svsoff/r || exit 1
        mkdir -p /tmp/svsoff/op && fw_firewalld_save /tmp/svsoff/op || exit 2
        before=$(fw_firewalld_foreign_fingerprint)
        fw_firewalld_apply /tmp/svsoff/r || exit 3
        [ "$(firewall-offline-cmd --get-zone-of-interface=eth0)" = svs ] || exit 4
        [ "$(firewall-offline-cmd --zone=svs --get-target)" = DROP ] || exit 5
        [ "$(fw_firewalld_foreign_fingerprint)" = "$before" ] || exit 6
        fw_firewalld_restore /tmp/svsoff/op || exit 7
        firewall-offline-cmd --get-zones | tr " " "\n" | grep -qx svs && exit 8
        fw_firewalld_apply /tmp/svsoff/r || exit 9
        fw_firewalld_remove || exit 10
        firewall-offline-cmd --get-zones | tr " " "\n" | grep -q "^svs" && exit 11
        firewall-offline-cmd --get-services | tr " " "\n" | grep -q "^svs-" && exit 12
        [ "$(fw_firewalld_foreign_fingerprint)" = "$before" ] || exit 13
        exit 0'
    echo "status=$status $output" >&3
    rm -rf /etc/firewalld; cp -a /tmp/svsoff/firewalld.orig /etc/firewalld
    [ "$status" -eq 0 ]
}

@test "ufw: every profile validated by ufw --dry-run" {
    command -v ufw >/dev/null || skip "ufw not installed"
    for p in minimal standard strict high custom; do
        run roundtrip ufw "$p"
        echo "$p: $output" >&3
        [ "$status" -eq 0 ]
    done
}

@test "ufw (inactive): apply, restore, remove only touch rules commented svs" {
    command -v ufw >/dev/null || skip "ufw not installed"
    cp -a /etc/ufw /tmp/svsoff/ufw.orig
    ufw allow 8080/tcp >/dev/null
    run libsh '
        fw_backend_load ufw && fw_ufw_render standard /tmp/svsoff/r && fw_ufw_validate /tmp/svsoff/r || exit 1
        mkdir -p /tmp/svsoff/op && fw_ufw_save /tmp/svsoff/op || exit 2
        before=$(fw_ufw_foreign_fingerprint)
        fw_ufw_apply /tmp/svsoff/r || exit 3
        n=$(ufw show added | grep -c "comment .svs.") ; [ "$n" -eq "$(grep -vc "^#" /tmp/svsoff/r)" ] || exit 4
        fw_ufw_apply /tmp/svsoff/r || exit 5   # idempotent
        [ "$(ufw show added | grep -c "comment .svs.")" -eq "$n" ] || exit 6
        fw_ufw_restore /tmp/svsoff/op || exit 7
        [ "$(_ufw_own)" = "$(cat /tmp/svsoff/op/saved.ufw)" ] || exit 8
        fw_ufw_apply /tmp/svsoff/r && fw_ufw_remove || exit 9
        [ "$(ufw show added | grep -c "comment .svs." || true)" -eq 0 ] || exit 10
        [ "$(fw_ufw_foreign_fingerprint)" = "$before" ] || exit 11
        ufw show added | grep -q "8080/tcp" || exit 12'
    echo "status=$status $output" >&3
    rm -rf /etc/ufw; cp -a /tmp/svsoff/ufw.orig /etc/ufw
    [ "$status" -eq 0 ]
}

@test "ufw: a default incoming policy other than deny is refused, never changed" {
    command -v ufw >/dev/null || skip "ufw not installed"
    printf 'DEFAULT_INPUT_POLICY="ACCEPT"\n' > /tmp/svsoff/ufwdefault
    run libsh 'fw_backend_load ufw && fw_ufw_render minimal /tmp/svsoff/r && SVS_FW_UFW_DEFAULTS=/tmp/svsoff/ufwdefault fw_ufw_validate /tmp/svsoff/r'
    [ "$status" -eq 1 ]
    [[ $output == *"default incoming policy is not deny"* ]]
    grep -q '^DEFAULT_INPUT_POLICY="DROP"' /etc/default/ufw
}
