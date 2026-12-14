{#- salt/svs/pki.sls — X.509 CA, SSH CA (and WireGuard server key): PKI minion only.
    CA private keys are created on this minion and never leave it. -#}
{%- from "svs/map.jinja" import svs with context %}
{%- from "svs/macros.jinja" import module_state with context %}
include:
  - svs
{%- set extra = {} %}
{%- if svs.pki_protect_root %}
{%- do extra.update({'SVS_PKI_ROOT_PASSFILE': '/root/.svs-pki-root-pass'}) %}
svs-pki-root-passphrase:
  file.managed:
    - name: /root/.svs-pki-root-pass
    - contents_pillar: svs:secrets:pki_root_passphrase
    - user: root
    - group: root
    - mode: '0400'
    - show_changes: False
{%- endif %}
{{ module_state(svs, 'certificates', extra) }}
