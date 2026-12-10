# Managed by stunnel-vpn-ssh (accesstrail).
{{SVS_STATE}}/access/alerts.jsonl {{SVS_STATE}}/access/collector.err {
    weekly
    rotate 26
    compress
    missingok
    notifempty
    create 0600 root root
}
