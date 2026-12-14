{#- salt/svs/packages.sls — framework prerequisites (service packages: installed by the framework) -#}
{%- from "svs/map.jinja" import svs with context %}
{%- set by_family = {
    'Debian': ['bash', 'python3', 'openssl', 'iproute2', 'curl', 'ca-certificates'],
    'RedHat': ['bash', 'python3', 'openssl', 'iproute', 'curl', 'ca-certificates'],
    'Suse': ['bash', 'python3', 'openssl', 'iproute2', 'curl', 'ca-certificates'],
    'Arch': ['bash', 'python', 'openssl', 'iproute2', 'curl', 'ca-certificates'],
    'Alpine': ['bash', 'python3', 'openssl', 'iproute2', 'curl', 'ca-certificates', 'coreutils', 'diffutils'],
} %}
{%- set family = grains['os_family'] %}
{%- if family in by_family %}
svs-prerequisites:
  pkg.installed:
    - pkgs: {{ (by_family[family] + (['git'] if svs.install_method == 'git' else [])) | tojson }}
{%- else %}
svs-prerequisites-unsupported:
  test.fail_without_changes:
    - name: "{{ grains['os'] }} ({{ family }}) is not supported: run bin/status.sh --system for the compatibility report"
{%- endif %}
