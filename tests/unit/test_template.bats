#!/usr/bin/env bats
load helpers
setup() { svs_setup; T="$BATS_TEST_TMPDIR"; }

@test "renders listed variables only" {
    printf 'port = {{PORT}}\nhost = {{HOST}}\n' > "$T/t.tpl"
    PORT=443 HOST='a&b\c'
    tpl_render "$T/t.tpl" "$T/out" PORT HOST
    run cat "$T/out"
    [ "${lines[0]}" = "port = 443" ]
    [ "${lines[1]}" = 'host = a&b\c' ]
}
@test "fails when a placeholder stays unresolved" {
    printf 'a={{A}}\nb={{B}}\n' > "$T/t.tpl"; A=1
    run tpl_render "$T/t.tpl" "$T/out" A
    [ "$status" -ne 0 ]
}
@test "fails when a listed variable is unset" {
    printf 'a={{A}}\n' > "$T/t.tpl"; unset A
    run tpl_render "$T/t.tpl" "$T/out" A
    [ "$status" -ne 0 ]
}
@test "rejects values containing newlines" {
    printf 'a={{A}}\n' > "$T/t.tpl"; A=$'x\ny'
    run tpl_render "$T/t.tpl" "$T/out" A
    [ "$status" -ne 0 ]
}
@test "no code execution from values" {
    printf 'a={{A}}\n' > "$T/t.tpl"; A='$(touch '"$T"'/pwned)`touch '"$T"'/pwned2`'
    tpl_render "$T/t.tpl" "$T/out" A
    [ ! -e "$T/pwned" ] && [ ! -e "$T/pwned2" ]
    grep -qF '$(touch' "$T/out"
}
@test "conditional blocks" {
    printf 'x\n{{#IF OPT}}\nopt on\n{{/IF OPT}}\ny\n' > "$T/t.tpl"
    OPT=yes; tpl_render "$T/t.tpl" "$T/on" OPT
    OPT=no;  tpl_render "$T/t.tpl" "$T/off" OPT
    grep -q 'opt on' "$T/on"; refute grep -q 'opt on' "$T/off"; grep -q '^y$' "$T/off"
}
