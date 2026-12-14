# Role `backup`

Runs `bin/backup.sh --encrypted` with the age recipients in `svs_backup_recipients` (public
keys, passed as `SVS_BACKUP_AGE_RECIPIENTS`), optionally fetching the encrypted archive to the
controller. Backups are never produced unencrypted. Fails clearly if the deployed framework
version has no `bin/backup.sh`.
