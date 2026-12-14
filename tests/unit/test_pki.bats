#!/usr/bin/env bats
load helpers
setup() {
    svs_setup
    export SVS_STATE="$BATS_TEST_TMPDIR/state"
    source "$SVS_ROOT/modules/certificates/module.sh"
    P="$BATS_TEST_TMPDIR/state/pki"
}
init() { pki_init >/dev/null 2>&1; }

@test "init: two-tier chain, constraints, private permissions, idempotent" {
    init
    openssl verify -CAfile "$P/root/ca.crt" "$P/issuing/ca.crt"
    openssl x509 -in "$P/root/ca.crt" -noout -text | grep -q 'CA:TRUE, pathlen:1'
    openssl x509 -in "$P/issuing/ca.crt" -noout -text | grep -q 'CA:TRUE, pathlen:0'
    openssl x509 -in "$P/issuing/ca.crt" -noout -text | grep -q 'ASN1 OID: secp384r1'
    [ "$(stat -c %a "$P")" = 700 ]
    [ "$(stat -c %a "$P/root/private/ca.key")" = 400 ]
    [ "$(stat -c %a "$P/issuing/private/ca.key")" = 400 ]
    [ "$(grep -c BEGIN "$P/crl-bundle.pem")" = 2 ]
    before=$(sha256sum "$P/root/private/ca.key")
    run pki_init; [ "$status" -eq 0 ]
    [ "$(sha256sum "$P/root/private/ca.key")" = "$before" ]
}
@test "init refuses to overwrite a partial PKI" {
    mkdir -p "$P/root/private"; echo x > "$P/root/private/ca.key"
    run pki_init; [ "$status" -ne 0 ]
    [ "$(cat "$P/root/private/ca.key")" = x ]
}
@test "client certificate: EKU clientAuth only, forced subject, verifies with CRL" {
    init
    pki_issue alice openvpn_client
    c="$P/issued/alice/cert.pem"
    openssl x509 -in "$c" -noout -text | grep -A1 'Extended Key Usage' | grep -q 'TLS Web Client Authentication'
    run bash -c "openssl x509 -in '$c' -noout -text | grep -A1 'Extended Key Usage' | grep -c 'Server Authentication'"
    [ "$output" = 0 ]
    openssl x509 -in "$c" -noout -subject | grep -q 'CN *= *alice'
    openssl x509 -in "$c" -noout -text | grep -q 'CA:FALSE'
    [ "$(stat -c %a "$P/issued/alice/key.pem")" = 600 ]
    pki_verify "$c" sslclient
    refute pki_verify "$c" sslserver
}
@test "server certificate requires a SAN and gets serverAuth" {
    init
    SVS_SAN="" run pki_issue vpn1 stunnel_server; [ "$status" -ne 0 ]
    SVS_SAN="DNS:vpn.example.com,IP:192.0.2.10" pki_issue vpn1 stunnel_server
    openssl x509 -in "$P/issued/vpn1/cert.pem" -noout -text | grep -q 'DNS:vpn.example.com, IP Address:192.0.2.10'
    pki_verify "$P/issued/vpn1/cert.pem" sslserver
}
@test "one active certificate per name; revocation then reissue with a new key" {
    init
    pki_issue bob openvpn_client
    run pki_issue bob openvpn_client; [ "$status" -ne 0 ]
    old="$P/issued/bob/cert.pem"; cp "$old" "$BATS_TEST_TMPDIR/old.pem"
    pki_revoke bob keyCompromise
    refute pki_verify "$BATS_TEST_TMPDIR/old.pem"
    openssl crl -in "$P/issuing/crl.pem" -noout -text | grep -q 'Key Compromise'
    pki_issue bob openvpn_client
    pki_verify "$P/issued/bob/cert.pem" sslclient
    [ "$(openssl x509 -in "$P/issued/bob/cert.pem" -noout -pubkey)" != "$(openssl x509 -in "$BATS_TEST_TMPDIR/old.pem" -noout -pubkey)" ]
    run pki_revoke nobody; [ "$status" -eq 2 ]
}
@test "CSR: key stays with the requester; requested extensions and subject are ignored" {
    init
    T=$BATS_TEST_TMPDIR
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/k.pem" 2>/dev/null
    openssl req -new -key "$T/k.pem" -subj "/CN=admin/O=Evil" -addext "basicConstraints=critical,CA:TRUE" \
        -addext "subjectAltName=DNS:bank.example" -out "$T/r.csr" 2>/dev/null
    pki_issue carol openvpn_client "$T/r.csr"
    c="$P/issued/carol/cert.pem"
    [ ! -e "$P/issued/carol/key.pem" ]
    openssl x509 -in "$c" -noout -text | grep -q 'CA:FALSE'
    run bash -c "openssl x509 -in '$c' -noout -text | grep -c 'bank.example'"; [ "$output" = 0 ]
    openssl x509 -in "$c" -noout -subject | grep -q 'CN *= *carol'
    run bash -c "openssl x509 -in '$c' -noout -subject | grep -c Evil"; [ "$output" = 0 ]
    # the same public key cannot be certified twice (not even for another name)
    run pki_issue dave openvpn_client "$T/r.csr"; [ "$status" -ne 0 ]
}
@test "CSR: weak keys and broken signatures are rejected" {
    init
    T=$BATS_TEST_TMPDIR
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$T/rsa.pem" 2>/dev/null
    openssl req -new -key "$T/rsa.pem" -subj "/CN=x" -out "$T/rsa.csr" 2>/dev/null
    run pki_issue weak openvpn_client "$T/rsa.csr"; [ "$status" -ne 0 ]
    printf 'garbage\n' > "$T/bad.csr"
    run pki_issue bad openvpn_client "$T/bad.csr"; [ "$status" -ne 0 ]
}
@test "names are validated" {
    init
    run pki_issue "../x" openvpn_client; [ "$status" -ne 0 ]
    run pki_issue "a b" openvpn_client; [ "$status" -ne 0 ]
    run pki_issue ok bogus_profile; [ "$status" -ne 0 ]
}
@test "real mutual-TLS handshake succeeds, then fails after revocation" {
    init
    T=$BATS_TEST_TMPDIR
    SVS_SAN="DNS:localhost,IP:127.0.0.1" pki_issue srv stunnel_server
    pki_issue cli stunnel_client
    port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
    serve() {
        openssl s_server -accept "$port" -naccept 1 -cert "$P/issued/srv/cert.pem" -key "$P/issued/srv/key.pem" \
            -cert_chain "$P/ca-chain.pem" -CAfile "$P/ca-chain.pem" -Verify 2 -verify_return_error \
            -CRL "$P/crl-bundle.pem" -crl_check_all -tls1_2 -quiet > "$T/srv.log" 2>&1 &
        echo $!
    }
    connect() {
        sleep 0.5
        echo hello | timeout 5 openssl s_client -connect "127.0.0.1:$port" -cert "$P/issued/cli/cert.pem" \
            -key "$P/issued/cli/key.pem" -CAfile "$P/ca-chain.pem" -verify_return_error -quiet 2>"$T/cli.err"
    }
    pid=$(serve); run connect; wait "$pid" || true
    [ "$status" -eq 0 ]
    pki_revoke cli
    pid=$(serve); run connect; wait "$pid" || true; kill "$pid" 2>/dev/null || true
    [ "$status" -ne 0 ] || grep -qi 'revoked' "$T/srv.log"
    grep -qi 'revoked' "$T/srv.log"
}
@test "private keys never appear in the log" {
    init; pki_issue eve openvpn_client
    run grep -c 'PRIVATE KEY' "$SVS_LOG_DIR/svs.log"; [ "$output" = 0 ]
}
@test "listing shows valid and revoked certificates" {
    init; pki_issue f1 openvpn_client; pki_issue f2 openvpn_client; pki_revoke f2
    run pki_list --all
    [[ $output == *"valid"*"f1"*"openvpn_client"* ]]
    [[ $output == *"REVOKED"*"f2"* ]]
}

@test "custom PKI_ORG: CN found wherever the CA policy puts it (active serials, list, duplicate refusal)" {
    export SVS_PKI_ORG="Example Corp"
    init
    pki_issue carol openvpn_client
    grep -q 'CN=carol' "$P/issuing/index.txt"
    [ -n "$(_pki_active_serials carol)" ]
    run pki_issue carol openvpn_client
    [ "$status" -ne 0 ]
    [[ $output == *"active certificate already exists"* ]]
    run pki_list
    [[ $output == *"carol "* ]]
    refute grep -q 'carol/O=' <<< "$output"
}
