{#- salt/svs/backup.sls — encrypted backup (age recipients are PUBLIC keys) -#}
{%- from "svs/map.jinja" import svs with context %}
include:
  - svs
{%- if not svs.backup_recipients %}
svs-backup-recipients-missing:
  test.fail_without_changes:
    - name: "set pillar svs:backup_recipients (age public keys): backups are always encrypted"
{%- else %}
svs-backup:
  cmd.run:
    - name: SVS_BACKUP_AGE_RECIPIENTS={{ svs.backup_recipients | join(',') | quote }} {{ svs.install_dir }}/bin/backup.sh --encrypted
    - onlyif: test -x {{ svs.install_dir }}/bin/backup.sh
    - require:
      - sls: svs
{%- endif %}
