# Client Profiles (OpenVPN, Architectures A and D)

## 1. Create and export

```sh
sudo bin/configure.sh --create-client alice                 # X.509 client certificate (openvpn_client profile)
sudo bin/configure.sh --export-client alice --out /root/export/alice
```

The export writes into the `--out` directory (0700):

| File | Produced by | Content | Mode |
|---|---|---|---|
| `alice.ovpn` | `openvpn_export_client NAME OUTFILE [CLIENT_HOSTNAME]` | single-file profile: settings, inline `<ca>`, `<cert>`, `<key>`, `<tls-crypt>` | 0600 |
| `stunnel-svs-client.conf`, `alice.crt`, `alice.key`, `ca-chain.pem` (Architecture A only) | `stunnel_export_client NAME OUTDIR [CLIENT_DIR]` | stunnel client configuration and its files | 0600 |

* Private keys are **never printed** on the terminal or in logs; only written to these files.
* An existing profile is overwritten only after confirmation (`--yes` in non-interactive runs).
* Export is refused for a revoked, expired or unknown identity, and for server certificates.
* If the client key was generated on the client (`--create-client alice --csr alice.csr`),
  the profile contains `key alice.key` instead of an inline key, and the export a
  `KEY-NOT-INCLUDED.txt` note for stunnel.
* `tls-crypt` is shared by all clients of the server: whoever holds a profile can reach the
  TLS handshake, but still needs a valid, non-revoked certificate to connect.

Transfer the files over an authenticated, encrypted channel and delete the export copy on the
server afterwards.

## 2. Architecture A profile (through stunnel)

```text
client
proto tcp-client
remote 127.0.0.1 11194                              # the local stunnel client
route 203.0.113.10 255.255.255.255 net_gateway      # keep the TLS transport outside the tunnel
remote-cert-tls server
verify-x509-name svs-openvpn-server name
push-peer-info
setenv UV_HOSTNAME alice-laptop
```

The `route ... net_gateway` line matters when the server pushes `redirect-gateway`: without
it the stunnel connection to the server would be routed into the tunnel it carries. It requires
`PUBLIC_ADDRESS` to be an IPv4 address (the export refuses a DNS name in Architecture A).

Client installation (Linux example):

```sh
sudo install -d -m 0700 /etc/stunnel/svs-client
sudo install -m 0600 stunnel-svs-client.conf alice.crt alice.key ca-chain.pem /etc/stunnel/svs-client/
sudo stunnel /etc/stunnel/svs-client/stunnel-svs-client.conf     # stunnel4 on Debian/Ubuntu
sudo openvpn --config alice.ovpn
```

On Windows and macOS install stunnel and an OpenVPN 2.5+ client (OpenVPN GUI / Tunnelblick),
adjust the paths at the top of `stunnel-svs-client.conf`, start stunnel first, then import the
profile. OpenVPN Connect 3.x accepts the profile; it ignores `setenv UV_HOSTNAME`.

## 3. Architecture D profile (native)

`proto udp` (or `tcp-client`) and `remote PUBLIC_ADDRESS OPENVPN_PORT`; no stunnel files.

## 4. Client identification (access trail)

`push-peer-info` sends `IV_PLAT`, `IV_PLAT_VER`, `IV_VER`, `IV_GUI_VER` and `UV_HOSTNAME` to the
server, where the access trail records them. These values are **declared by the client**: they
help an investigation, they do not authenticate anything. Pass the third argument of the export
to set the hostname (default: the identity name).

## 5. Revocation

```sh
sudo bin/configure.sh --revoke-client alice --reason keyCompromise
```

Revokes every credential of `alice`, refreshes the CRL in stunnel (reload) and OpenVPN, and
disconnects the active OpenVPN session. Deleting a profile or a certificate file is **not**
revocation: a copy of the profile remains usable until the certificate is revoked.
