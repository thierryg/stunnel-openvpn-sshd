{#- salt/svs/users.sls — accounts (users module) and identities on the PKI minion -#}
{%- from "svs/map.jinja" import svs with context %}
{%- from "svs/macros.jinja" import module_state with context %}
include:
  - svs
{{ module_state(svs, 'users') }}
{%- if 'svs-pki' in grains.get('roles', []) %}
{%- set cli = svs.install_dir ~ '/bin/configure.sh' %}
{%- for id in svs.identities %}
{%- set name = id.get('name', '') %}
{%- set vpn = id.get('vpn', 'openvpn') %}
{%- if not (name | regex_match('^([A-Za-z0-9][A-Za-z0-9_.-]{0,62})$')) or '..' in name or vpn not in ['openvpn', 'wireguard', 'none'] %}
svs-identity-{{ loop.index }}-invalid:
  test.fail_without_changes:
    - name: "invalid identity definition #{{ loop.index }}"
{%- else %}
{%- set active = "{0} --list-certificates | grep -qE '^(valid +{1}[/ ]|{1} +[^ ]+ +[^ ]+ +active$|[0-9]+ +user +{1} +[^ ]+ +[^ ]+ +valid )'".format(cli, name) %}
{%- if id.get('state', 'present') == 'present' %}
{%- set args = ['--create-client', name, '--vpn', vpn, '--yes'] %}
{%- if id.get('wg_pubkey') %}{% do args.extend(['--wg-pubkey', id.wg_pubkey]) %}{% endif %}
{%- if id.get('csr_source') %}{% do args.extend(['--csr', svs.state_dir ~ '/inbox/' ~ name ~ '.csr']) %}
svs-identity-{{ name }}-csr:
  file.managed:
    - name: {{ svs.state_dir }}/inbox/{{ name }}.csr
    - source: {{ id.csr_source }}
    - makedirs: True
    - mode: '0600'
    - require_in:
      - cmd: svs-identity-{{ name }}
{%- endif %}
{%- if id.get('ssh_pubkey_source') %}{% do args.extend(['--ssh-pubkey', svs.state_dir ~ '/inbox/' ~ name ~ '.ssh.pub']) %}
svs-identity-{{ name }}-sshpub:
  file.managed:
    - name: {{ svs.state_dir }}/inbox/{{ name }}.ssh.pub
    - source: {{ id.ssh_pubkey_source }}
    - makedirs: True
    - mode: '0600'
    - require_in:
      - cmd: svs-identity-{{ name }}
{%- endif %}
{%- for opt in ['principals', 'validity', 'client_host'] %}
{%- if id.get(opt) %}{% do args.extend(['--' ~ opt | replace('_', '-'), id[opt] | string]) %}{% endif %}
{%- endfor %}
svs-identity-{{ name }}:
  cmd.run:
    - name: {{ cli }} {{ args | map('quote') | join(' ') }}
    - unless: {{ active | yaml_squote }}
    - require:
      - sls: svs
{%- else %}
svs-identity-{{ name }}-revoke:
  cmd.run:
    - name: {{ cli }} --revoke-client {{ name }} --reason {{ id.get('reason', 'cessationOfOperation') }} --yes
    - onlyif: {{ active | yaml_squote }}
    - require:
      - sls: svs
{%- endif %}
{%- endif %}
{%- endfor %}
{%- endif %}
