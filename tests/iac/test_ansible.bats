#!/usr/bin/env bats
# Ansible against the test container itself (connection: local, root). Never run on a host.
# Covers: check mode changes nothing, explicit confirmation gates, apply, idempotence
# (changed=0), identities (create/revoke), configuration validation.

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "refusing to run Ansible against a non-container host"
    command -v python3 >/dev/null && python3 -c 'import apt' 2>/dev/null \
        || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-apt >/dev/null 2>&1 || true
    mkdir -p /etc/cron.d /tmp/iac-keys
    touch /var/log/auth.log
    [ -f /tmp/iac-keys/bob ] || ssh-keygen -q -t ed25519 -N '' -C bob -f /tmp/iac-keys/bob
}

setup() {
    cd /src/ansible
    export ANSIBLE_CONFIG=/src/ansible/ansible.cfg ANSIBLE_NOCOLOR=1 ANSIBLE_FORCE_COLOR=0
    PB=(ansible-playbook -i /src/tests/iac/inventory.yml -e @/src/tests/iac/test-vars.yml)
}

recap_changed() { sed -nE 's/^localhost +: .*changed=([0-9]+).*/\1/p' <<< "$1" | tail -n1; }
recap_failed() { sed -nE 's/^localhost +: .*failed=([0-9]+).*/\1/p' <<< "$1" | tail -n1; }

@test "1 check mode on a fresh host changes nothing" {
    run "${PB[@]}" playbooks/site.yml --check --diff
    echo "$output" | tail -n 20
    [ "$status" -eq 0 ]
    [ ! -e /opt/stunnel-vpn-ssh ] && [ ! -e /var/lib/stunnel-vpn-ssh ] && [ ! -e /etc/stunnel-vpn-ssh ]
}

@test "2 apply without explicit confirmation is refused" {
    run "${PB[@]}" playbooks/site.yml
    [ "$status" -ne 0 ]
    [[ $output == *"svs_apply=true"* ]]
    [ ! -e /opt/stunnel-vpn-ssh ]
}

@test "3 apply deploys the framework, PKI and access trail" {
    run "${PB[@]}" playbooks/site.yml -e svs_apply=true
    echo "$output" | tail -n 30
    [ "$status" -eq 0 ]
    [ "$(recap_changed "$output")" -gt 0 ]
    [ -s /var/lib/stunnel-vpn-ssh/pki/issuing/ca.crt ]
    [ -s /var/lib/stunnel-vpn-ssh/ssh-ca/user_ca.pub ]
    [ -f /etc/cron.d/svs-access ]
    grep -qx 'PKI_ORG=Example Org' /etc/stunnel-vpn-ssh/pki.conf
    [ "$(stat -c %a /etc/stunnel-vpn-ssh/pki.conf)" = 640 ]
    [ "$(stat -c %a /var/lib/stunnel-vpn-ssh)" = 700 ]
}

@test "4 second apply is idempotent (changed=0)" {
    run "${PB[@]}" playbooks/site.yml -e svs_apply=true
    echo "$output" | tail -n 5
    [ "$status" -eq 0 ]
    [ "$(recap_changed "$output")" -eq 0 ]
}

@test "5 check mode on the deployed host reports no change" {
    before=$(find /etc/stunnel-vpn-ssh /var/lib/stunnel-vpn-ssh /etc/cron.d -type f -exec sha256sum {} + | sort)
    run "${PB[@]}" playbooks/site.yml --check --diff
    [ "$status" -eq 0 ]
    [ "$(recap_changed "$output")" -eq 0 ]
    after=$(find /etc/stunnel-vpn-ssh /var/lib/stunnel-vpn-ssh /etc/cron.d -type f -exec sha256sum {} + | sort)
    [ "$before" = "$after" ]
}

@test "6 identities: create, idempotent, revoke through revoke.yml and through state=revoked" {
    run "${PB[@]}" playbooks/users.yml -e svs_apply=true
    echo "$output" | tail -n 15
    [ "$status" -eq 0 ]
    /opt/stunnel-vpn-ssh/bin/configure.sh --list-certificates > /tmp/list1
    grep -qE '^valid +alice ' /tmp/list1
    grep -qE '^[0-9]+ +user +bob ' /tmp/list1

    run "${PB[@]}" playbooks/users.yml -e svs_apply=true
    [ "$status" -eq 0 ]; [ "$(recap_changed "$output")" -eq 0 ]

    run "${PB[@]}" playbooks/revoke.yml -e svs_apply=true -e svs_revoke_name=alice
    echo "$output" | tail -n 15
    [ "$status" -eq 0 ]
    /opt/stunnel-vpn-ssh/bin/configure.sh --list-certificates | grep -qE '^REVOKED +alice '

    run "${PB[@]}" playbooks/users.yml -e svs_apply=true \
        -e '{"svs_identities": [{"name": "bob", "vpn": "none", "state": "revoked"}]}'
    [ "$status" -eq 0 ]
    /opt/stunnel-vpn-ssh/bin/configure.sh --list-certificates | grep -qE '^[0-9]+ +user +bob .*REVOKED'
    run "${PB[@]}" playbooks/users.yml -e svs_apply=true \
        -e '{"svs_identities": [{"name": "bob", "vpn": "none", "state": "revoked"}]}'
    [ "$(recap_changed "$output")" -eq 0 ]
}

@test "7 SSH changes need svs_confirm_critical" {
    run "${PB[@]}" playbooks/ssh.yml -e svs_apply=true -e '{"svs_modules": ["openssh"]}'
    [ "$status" -ne 0 ]
    [[ $output == *"can cut administrative access"* ]]
}

@test "8 configuration values are validated (no code in configuration)" {
    run "${PB[@]}" playbooks/pki.yml -e svs_apply=true -e '{"svs_pki_config": {"PKI_ORG": "$(id)"}}'
    [ "$status" -ne 0 ]
    run "${PB[@]}" playbooks/pki.yml -e svs_apply=true -e '{"svs_pki_config": {"bad_key": "x"}}'
    [ "$status" -ne 0 ]
    grep -qx 'PKI_ORG=Example Org' /etc/stunnel-vpn-ssh/pki.conf
}

@test "9 audit playbook is read-only" {
    run "${PB[@]}" playbooks/audit.yml -e svs_apply=true -e svs_audit_fetch=false
    echo "$output" | tail -n 8
    [ "$status" -eq 0 ]
    [ "$(recap_changed "$output")" -eq 0 ]
}
