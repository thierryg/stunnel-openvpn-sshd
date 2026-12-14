{#- salt/svs/audit.sls — read-only status / health / audit. Salt reports cmd.run as "changed"
    even for read-only commands; nothing on the minion is modified. -#}
{%- from "svs/map.jinja" import svs with context %}
include:
  - svs
svs-audit-status:
  cmd.run:
    - name: {{ svs.install_dir }}/bin/status.sh --all
    - require:
      - sls: svs
svs-audit-healthcheck:
  cmd.run:
    - name: {{ svs.install_dir }}/bin/healthcheck.sh --all
    - onlyif: test -x {{ svs.install_dir }}/bin/healthcheck.sh
    - success_retcodes: [0, 1]
svs-audit-full:
  cmd.run:
    - name: {{ svs.install_dir }}/bin/audit.sh --full
    - onlyif: test -x {{ svs.install_dir }}/bin/audit.sh
    - success_retcodes: [0, 1]
