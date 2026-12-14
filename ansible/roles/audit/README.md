# Role `audit`

Read-only: `bin/status.sh --all`, `bin/healthcheck.sh --all` and `bin/audit.sh --full` when
available, summary of `[FAIL]`/`[WARN]` lines and retrieval of the latest report. Never reports
a change and also runs in check mode.
