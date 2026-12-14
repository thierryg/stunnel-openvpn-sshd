{#- salt/svs/wireguard.sls — framework module "wireguard" -#}
{%- from "svs/map.jinja" import svs with context %}
{%- from "svs/macros.jinja" import module_state with context %}
include:
  - svs
{{ module_state(svs, 'wireguard') }}
