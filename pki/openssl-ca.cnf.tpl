# Managed by stunnel-vpn-ssh — {{CA_LABEL}}
# Never edit by hand: regenerated from pki/openssl-ca.cnf.tpl.
# SVS_SAN must be exported (OpenSSL expands $ENV:: when loading the file).

[ ca ]
default_ca = svs_ca

[ svs_ca ]
dir               = {{CA_DIR}}
database          = $dir/index.txt
new_certs_dir     = $dir/newcerts
certificate       = $dir/ca.crt
private_key       = $dir/private/ca.key
serial            = $dir/serial
crlnumber         = $dir/crlnumber
crl               = $dir/crl.pem
default_md        = {{CA_MD}}
default_days      = {{LEAF_DAYS}}
default_crl_days  = {{CRL_DAYS}}
policy            = svs_policy
unique_subject    = no
# Extensions requested in a CSR are NEVER copied (a CSR cannot ask for CA:TRUE or extra SANs)
copy_extensions   = none
email_in_dn       = no
preserve          = no
name_opt          = ca_default
cert_opt          = ca_default

[ svs_policy ]
commonName             = supplied
organizationName       = optional
organizationalUnitName = optional
countryName            = optional

[ req ]
distinguished_name = req_dn
prompt             = no
string_mask        = utf8only
default_md         = {{CA_MD}}

[ req_dn ]
CN = svs-placeholder

[ v3_root_ca ]
basicConstraints       = critical, CA:true, pathlen:1
keyUsage               = critical, keyCertSign, cRLSign
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always

[ v3_issuing_ca ]
basicConstraints       = critical, CA:true, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always

[ stunnel_server ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature, keyAgreement
extendedKeyUsage       = serverAuth
subjectAltName         = $ENV::SVS_SAN
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer

[ openvpn_server ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature, keyAgreement
extendedKeyUsage       = serverAuth
subjectAltName         = $ENV::SVS_SAN
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer

[ stunnel_client ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature, keyAgreement
extendedKeyUsage       = clientAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer

[ openvpn_client ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature, keyAgreement
extendedKeyUsage       = clientAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer
