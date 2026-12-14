{#- salt/svs/init.sls — deploy the framework (pinned) and the site configuration -#}
{%- from "svs/map.jinja" import svs with context %}
include:
  - svs.packages

svs-etc-dir:
  file.directory:
    - name: {{ svs.etc_dir }}
    - user: root
    - group: root
    - mode: '0750'

svs-state-dir:
  file.directory:
    - name: {{ svs.state_dir }}
    - user: root
    - group: root
    - mode: '0700'

{%- if svs.install_method == 'git' %}
svs-framework:
  git.latest:
    - name: {{ svs.git_repo }}
    - rev: {{ svs.version }}
    - target: {{ svs.install_dir }}
    - force_reset: False
    - require:
      - sls: svs.packages
{%- else %}
svs-framework:
  file.recurse:
    - name: {{ svs.install_dir }}
    - source: salt://svs-framework
    - user: root
    - group: root
    - dir_mode: '0755'
    - file_mode: keep
    - exclude_pat: E@^(logs|tests|\.git)/
{%- endif %}

{%- for file, values in svs.config | dictsort %}
{%- set bad = [] %}
{%- if not (file | regex_match('^([a-z]+\\.conf)$')) %}{% do bad.append(file) %}{% endif %}
{%- for k, v in values | dictsort %}
{%- if not (k | regex_match('^([A-Z][A-Z0-9_]*)$')) or ('\n' in (v | string)) or ('`' in (v | string)) or ('$(' in (v | string)) %}{% do bad.append(k) %}{% endif %}
{%- endfor %}
{%- if bad %}
svs-config-{{ loop.index }}-invalid:
  test.fail_without_changes:
    - name: "invalid configuration in pillar svs:config:{{ file }}: {{ bad | join(', ') }}"
{%- else %}
svs-config-{{ file }}:
  file.managed:
    - name: {{ svs.etc_dir }}/{{ file }}
    - user: root
    - group: root
    - mode: '0640'
    - contents: |
        # {{ svs.etc_dir }}/{{ file }} — managed by Salt. Local edits are overwritten.
        {%- for k, v in values | dictsort %}
        {{ k }}={{ v }}
        {%- endfor %}
    - require:
      - file: svs-etc-dir
{%- endif %}
{%- endfor %}
