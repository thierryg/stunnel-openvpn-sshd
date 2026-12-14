#!/usr/bin/env bash
# tests/iac/run.sh — IaC checks. Must run INSIDE the disposable test container:
#   tests/run-in-container.sh --root -- tests/iac/run.sh
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
[ -f /.dockerenv ] || { echo "refusing: run inside the test container (tests/run-in-container.sh --root)" >&2; exit 64; }
rc=0
step() { echo "== $*"; }
step yamllint
yamllint -s -c tests/iac/yamllint.yml ansible tests/iac saltstack/pillar/top.sls saltstack/salt/top.sls || rc=1
step "ansible-lint (profile production)"
(cd ansible && ansible-lint -q) || rc=1
step "syntax-check"
n=0
for p in ansible/playbooks/*.yml; do
    (cd ansible && ansible-playbook -i inventory/staging.yml --syntax-check "${p#ansible/}" >/dev/null) || { echo "FAIL $p"; rc=1; }
    n=$((n+1))
done
echo "$n playbooks checked"
step "salt render"
python3 tests/iac/salt_render.py || rc=1
if [ "$(id -u)" -eq 0 ]; then
    step "ansible real run (connection local)"
    bats tests/iac/test_ansible.bats || rc=1
else
    echo "== ansible real run skipped (needs --root)"
fi
exit $rc
