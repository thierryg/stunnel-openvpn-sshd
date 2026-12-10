# Trust Boundaries

```mermaid
flowchart LR
    subgraph Z0["Z0 Internet - untrusted"]
      ATT["any host"]
    end
    subgraph Z1["Z1 Admin workstation - trusted device, untrusted network"]
      CK["client keys and certs<br/>ssh user cert"]
    end
    subgraph Z2["Z2 Server edge - stunnel process"]
      STS["stunnel<br/>unprivileged user, chroot where supported"]
    end
    subgraph Z3["Z3 VPN endpoint"]
      VPN["OpenVPN (nobody/openvpn user) or WireGuard (kernel)"]
    end
    subgraph Z4["Z4 Host administration plane"]
      SSHD["sshd"]
      ROOT["root shell / sudo"]
    end
    subgraph Z5["Z5 PKI and secrets - highest trust"]
      CA["X.509 root CA (offline capable)<br/>issuing CA<br/>SSH user CA, SSH host CA<br/>WireGuard server private key"]
    end
    ATT -- "B1: TLS mTLS" --> STS
    CK -- "B1" --> STS
    STS -- "B2: loopback" --> VPN
    VPN -- "B3: Netfilter policy" --> SSHD
    SSHD -- "B4: user cert + principals + sudo policy" --> ROOT
    CA -. "B5: issuance only, never online on the data path" .-> STS
```

| Boundary | Crossing                          | Control                                                                                     | Failure mode if bypassed                         |
|----------|-----------------------------------|---------------------------------------------------------------------------------------------|--------------------------------------------------|
| B1       | Internet → stunnel                 | TLS ≥ 1.2, mutual authentication, `verifyChain`, CRL, `checkHost`/EKU, firewall allowlist    | unauthenticated access to the VPN listener       |
| B2       | stunnel → VPN                      | loopback binding, anti-spoofing of 127.0.0.0/8, VPN's own authentication (OpenVPN TLS + tls-crypt; WireGuard keys) | VPN still authenticates: defence in depth |
| B3       | VPN → host services                | Netfilter: SSH only on `tun0`/`wg0`, client isolation, explicit forward allowlist             | lateral movement between VPN clients            |
| B4       | SSH → privileged shell             | SSH user certificates with principals and validity, `AllowGroups`, KRL, sudo policy, audit  | privilege escalation                            |
| B5       | PKI → services                     | CA private keys never on the data path; root CA offline capable; files 0600 root; encrypted backups | forgery of any identity                    |

## Principles applied

* **Zero Trust:** each boundary authenticates independently; passing B1 grants
  nothing at B3/B4.
* **Least privilege:** stunnel and OpenVPN drop privileges (`setuid`/`user`,
  `group`); systemd sandboxing per service; the framework itself requires root
  only for system changes (`status`, `audit` run unprivileged where possible).
* **Separation of duties:** the CA operator (issues/revokes) can be a different
  person and machine than the server operator; the framework supports
  importing CSRs and signed certificates.
