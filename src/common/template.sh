#!/usr/bin/env bash
# src/common/template.sh — minimal, eval-free template rendering.
#
# Templates use {{NAME}} placeholders (NAME = [A-Z][A-Z0-9_]*). Rendering
# substitutes ONLY the variables explicitly listed by the caller, then fails
# if any placeholder remains — a missing value can never silently produce
# an incomplete security configuration.
#
# Conditional blocks:  {{#IF NAME}} ... {{/IF NAME}}  kept when NAME is "yes",
# removed otherwise. Blocks may not be nested with the same NAME.
#
#   tpl_render templates/stunnel/server.conf.tpl /tmp/out.conf STUNNEL_PORT CERT_FILE ...
#
# Values must not contain newlines (validated). No eval, no command substitution
# inside templates: the content is processed as data by awk.

tpl_render() {
    local tpl="$1" out="$2"; shift 2
    local name assignments=()
    [[ -r $tpl ]] || { log_error "template not readable" "template=$tpl"; return 1; }
    for name in "$@"; do
        [[ $name =~ ^[A-Z][A-Z0-9_]*$ ]] || { log_error "invalid template variable name" "name=$name"; return 1; }
        if [[ -z ${!name+x} ]]; then
            log_error "template variable not set" "name=$name" "template=$tpl"; return 1
        fi
        if [[ ${!name} == *$'\n'* ]]; then
            log_error "template value contains a newline" "name=$name"; return 1
        fi
        assignments+=("$name=${!name}")
    done
    # Values are passed through the environment (TPL_V_<NAME>) so that awk never
    # interprets backslashes or ampersands in them.
    local env_args=() a
    for a in "${assignments[@]+"${assignments[@]}"}"; do
        env_args+=("TPL_V_${a%%=*}=${a#*=}")
    done
    # shellcheck disable=SC2016 # awk program, not shell
    env "${env_args[@]+"${env_args[@]}"}" awk '
        function val(n) { return ENVIRON["TPL_V_" n] }
        function defined(n) { return (("TPL_V_" n) in ENVIRON) }
        BEGIN { skip = 0 }
        {
            line = $0
            if (match(line, /^[ \t]*\{\{#IF [A-Z][A-Z0-9_]*\}\}[ \t]*$/)) {
                n = line; sub(/^[ \t]*\{\{#IF /, "", n); sub(/\}\}[ \t]*$/, "", n)
                if (!defined(n)) { printf "undefined condition %s\n", n > "/dev/stderr"; err = 1 }
                stack[++depth] = n
                if (skip == 0 && val(n) != "yes") skip = depth
                next
            }
            if (match(line, /^[ \t]*\{\{\/IF [A-Z][A-Z0-9_]*\}\}[ \t]*$/)) {
                if (skip == depth) skip = 0
                depth--
                next
            }
            if (skip) next
            out = ""
            while (match(line, /\{\{[A-Z][A-Z0-9_]*\}\}/)) {
                n = substr(line, RSTART + 2, RLENGTH - 4)
                if (defined(n)) { out = out substr(line, 1, RSTART - 1) val(n) }
                else { out = out substr(line, 1, RSTART + RLENGTH - 1) }
                line = substr(line, RSTART + RLENGTH)
            }
            print out line
        }
        END { if (depth != 0) { print "unbalanced IF blocks" > "/dev/stderr"; err = 1 } exit err }
    ' "$tpl" > "$out" || { log_error "template rendering failed" "template=$tpl"; return 1; }
    if grep -qE '\{\{[#/]?[A-Z][A-Z0-9_ ]*\}\}' "$out"; then
        log_error "unresolved placeholders after rendering" "template=$tpl" \
            "placeholders=$(grep -oE '\{\{[#/]?[A-Z][A-Z0-9_ ]*\}\}' "$out" | sort -u | tr '\n' ' ')"
        return 1
    fi
}
