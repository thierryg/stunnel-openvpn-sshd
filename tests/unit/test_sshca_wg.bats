#!/usr/bin/env bats
load helpers
setup() {
    svs_setup
    export SVS_STATE="$BATS_TEST_TMPDIR/state"
    source "$SVS_ROOT/modules/certificates/module.sh"
    T=$BATS_TEST_TMPDIR
    sshca_init >/dev/null 2>&1
    ssh-keygen -q -t ed25519 -N '' -C alice -f "$T/alice"
}

@test "SSH CA: user certificate carries key id, principals, serial, restrictive options" {
    cert=$(sshca_sign_user alice "$T/alice.pub" alice,ops +8h laptop-01 10.99.0.0/24)
    info=$(ssh-keygen -Lf "$cert")
    [[ $info == *'Key ID: "alice@laptop-01"'* ]]
    [[ $info == *"Serial: 1"* ]]
    [[ $info == *alice* && $info == *ops* ]]
    [[ $info == *"source-address 10.99.0.0/24"* ]]
    [[ $info == *permit-pty* ]]
    [[ $info != *permit-port-forwarding* && $info != *permit-agent-forwarding* ]]
    [ "$(stat -c %a "$(sshca_dir)/user_ca")" = 600 ]
}
@test "SSH CA: rejects weak or private keys and invalid inputs" {
    ssh-keygen -q -t rsa -b 2048 -N '' -f "$T/rsa"
    run sshca_sign_user bob "$T/rsa.pub"; [ "$status" -ne 0 ]
    run sshca_sign_user bob "$T/alice"; [ "$status" -ne 0 ]
    run sshca_sign_user bob "$T/alice.pub" "root;id"; [ "$status" -ne 0 ]
    run sshca_sign_user bob "$T/alice.pub" bob 8h; [ "$status" -ne 0 ]
}
@test "SSH CA: revocation puts serials and keys in the KRL; revoked keys cannot be re-signed" {
    cert=$(sshca_sign_user alice "$T/alice.pub")
    refute sshca_key_revoked "$cert"
    sshca_revoke alice
    sshca_key_revoked "$cert"
    sshca_key_revoked "$T/alice.pub"
    run sshca_sign_user alice2 "$T/alice.pub"; [ "$status" -ne 0 ]
    run sshca_list; [[ $output == *REVOKED* ]]
}
@test "SSH CA: host certificate" {
    ssh-keygen -q -t ed25519 -N '' -f "$T/host"
    sshca_sign_host "$T/host.pub" vpn.example.com,10.99.0.1 > "$T/host-cert.pub"
    ssh-keygen -Lf "$T/host-cert.pub" | grep -q 'host certificate'
}
@test "WireGuard: peers get keys, PSK, unique addresses; reuse and server key refused" {
    wg_server_init
    wg_peer_create p1
    wg_peer_create p2
    [ "$(cat "$(wg_dir)/peers/p1.addr")" = 10.98.0.2 ]
    [ "$(cat "$(wg_dir)/peers/p2.addr")" = 10.98.0.3 ]
    [ "$(stat -c %a "$(wg_dir)/private/p1.key")" = 600 ]
    [ "$(stat -c %a "$(wg_dir)/peers/p1.psk")" = 600 ]
    [ "$(wg pubkey < "$(wg_dir)/private/p1.key")" = "$(cat "$(wg_dir)/peers/p1.pub")" ]
    run wg_peer_create p3 "$(cat "$(wg_dir)/server/public.key")"; [ "$status" -ne 0 ]
    run wg_peer_create p3 "$(cat "$(wg_dir)/peers/p1.pub")"; [ "$status" -ne 0 ]
    run wg_peer_create p3 "not-a-key"; [ "$status" -ne 0 ]
    k=$(wg genkey | wg pubkey); wg_peer_create p4 "$k"
    [ ! -e "$(wg_dir)/private/p4.key" ]
}
@test "WireGuard: revocation removes the peer, destroys secrets, keeps an audit copy" {
    wg_server_init; wg_peer_create p1
    pub=$(cat "$(wg_dir)/peers/p1.pub")
    wg_peer_revoke p1
    [ ! -e "$(wg_dir)/peers/p1.pub" ] && [ ! -e "$(wg_dir)/private/p1.key" ] && [ ! -e "$(wg_dir)/peers/p1.psk" ]
    run wg_peer_create p1 "$pub"; [ "$status" -ne 0 ]
    run wg_peer_list; [[ $output == *REVOKED* ]]
    wg_peer_create p5; [ "$(cat "$(wg_dir)/peers/p5.addr")" = 10.98.0.2 ]
}
@test "identity lifecycle: create (cert + SSH) then revoke everything with verification" {
    pki_init >/dev/null 2>&1
    run id_create_client alice --vpn openvpn --ssh-pubkey "$T/alice.pub" --client-host laptop-01
    [ "$status" -eq 0 ]; [[ $output == *"[OK]   X.509 client certificate verifies"* ]]
    run id_revoke_client alice keyCompromise
    echo "$output"
    [ "$status" -eq 0 ]
    [[ $output == *"[OK]   X.509 certificate rejected by chain+CRL verification"* ]]
    [[ $output == *"in KRL"* ]]
    [[ $output == *"[WARN] stunnel_reload_crl not applied"* ]]
    run id_revoke_client ghost; [ "$status" -ne 0 ]
}
