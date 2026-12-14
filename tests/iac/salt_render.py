#!/usr/bin/env python3
"""Render every SaltStack .sls with Jinja2 + YAML using fake grains/pillar.

What this proves: templates render, produce valid YAML with Salt's state structure
(id -> {module.function: [args]}), include/require references resolve, safety gates
appear when expected, and no plaintext secret is present.
What it does NOT prove: salt-call execution (Salt is not packaged in Debian 13 and was
not executed). Salt-specific Jinja filters are emulated below.
"""
import copy, glob, os, re, shlex, sys
import jinja2, yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "saltstack")
SALT, PILLAR = os.path.join(ROOT, "salt"), os.path.join(ROOT, "pillar")
KNOWN = {"file.directory", "file.managed", "file.recurse", "git.latest", "pkg.installed",
         "cmd.run", "test.nop", "test.fail_without_changes"}
SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    re.compile(r"(?i)(password|passphrase|secret|token|license_key)[ \t]*[:=][ \t]*['\"]?(?!CHANGE-ME)[A-Za-z0-9+/_.-]{8,}"),
    re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{20,}"),
]
failures = []


def check(cond, msg):
    if not cond:
        failures.append(msg)


def regex_match(value, pattern):
    m = re.match(pattern, str(value))
    return list(m.groups()) if m else None


def env_for(grains, pillar):
    e = jinja2.Environment(loader=jinja2.FileSystemLoader(SALT), extensions=["jinja2.ext.do"],
                           undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
    e.filters.update(
        regex_match=regex_match,
        regex_replace=lambda v, p, r: re.sub(p, r, str(v)),
        quote=lambda v: shlex.quote(str(v)),
        yaml_squote=lambda v: "'" + str(v).replace("'", "''") + "'",
        tojson=lambda v: yaml.safe_dump(v, default_flow_style=True).strip(),
    )

    def pillar_get(key, default=None):
        cur = pillar
        for part in key.split(":"):
            if not isinstance(cur, dict) or part not in cur:
                return copy.deepcopy(default)
            cur = cur[part]
        return copy.deepcopy(cur)

    e.globals.update(grains=grains, pillar=pillar, salt={"pillar.get": pillar_get})
    return e


def render(env, rel):
    return env.get_template(rel).render()


def load_pillar(files):
    merged = {}
    for f in files:
        data = yaml.safe_load(open(os.path.join(PILLAR, f))) or {}
        for k, v in data.items():
            if isinstance(v, dict) and isinstance(merged.get(k), dict):
                merged[k].update(v)
            else:
                merged[k] = v
    return merged


def validate_state(name, data, all_ids):
    check(isinstance(data, dict), f"{name}: not a mapping")
    for sid, body in data.items():
        if sid == "include":
            for inc in body:
                check(os.path.exists(os.path.join(SALT, *inc.split("."))) or
                      os.path.exists(os.path.join(SALT, *inc.split(".")) + ".sls"),
                      f"{name}: include {inc} not found")
            continue
        check(isinstance(body, dict) and len(body) == 1, f"{name}:{sid}: one state function expected")
        fn, args = next(iter(body.items()))
        check(fn in KNOWN, f"{name}:{sid}: unknown state function {fn}")
        check(isinstance(args, list), f"{name}:{sid}: arguments must be a list")
        for arg in args:
            for req_key in ("require", "require_in"):
                if isinstance(arg, dict) and req_key in arg:
                    for req in arg[req_key]:
                        (kind, target), = req.items()
                        if kind != "sls":
                            check(target in all_ids, f"{name}:{sid}: {req_key} {kind}:{target} unknown")


def scenario(label, grains, pillar, expect):
    env = env_for(grains, pillar)
    states = sorted(os.path.relpath(p, SALT) for p in glob.glob(os.path.join(SALT, "svs", "*.sls")))
    rendered = {}
    for rel in ["top.sls"] + states:
        try:
            text = render(env, rel)
            rendered[rel] = (text, yaml.safe_load(text) or {})
        except Exception as exc:  # noqa: BLE001
            failures.append(f"[{label}] {rel}: {type(exc).__name__}: {exc}")
    ids = {sid for _, data in rendered.values() if isinstance(data, dict) for sid in data if sid != "include"}
    for rel in ["svs/init.sls", "svs/packages.sls"] + [s for s in states if s not in ("svs/init.sls", "svs/packages.sls")]:
        if rel in rendered:
            validate_state(f"[{label}] {rel}", rendered[rel][1], ids)
    for rel, needle in expect:
        text = rendered.get(rel, ("",))[0]
        check(re.search(needle, text), f"[{label}] {rel}: expected /{needle}/")
    return len(rendered)


def main():
    base_pillar = load_pillar(["svs/defaults.sls", "svs/users.sls"])
    debian = {"id": "vpn01.example.net", "os": "Debian", "os_family": "Debian", "roles": ["svs-pki", "vpn-server"]}
    n = 0
    # 1. defaults: critical modules gated, wireguard not selected, no identities
    n += scenario("defaults", debian, base_pillar, [
        ("svs/openssh.sls", r"svs-openssh-critical-gate:\s+test.fail_without_changes"),
        ("svs/firewall.sls", r"svs-firewall-critical-gate"),
        ("svs/wireguard.sls", r"svs-wireguard-not-selected"),
        ("svs/stunnel.sls", r"--module stunnel --yes"),
        ("svs/stunnel.sls", r"--module stunnel --dry-run"),
        ("svs/init.sls", r"PKI_ORG=Example Org"),
        ("svs/backup.sls", r"svs-backup-recipients-missing"),
    ])
    # 2. confirmed critical change, identities, protected root key, backups
    p2 = copy.deepcopy(base_pillar)
    p2["svs"].update(confirm_critical=True, pki_protect_root=True, backup_recipients=["age1examplepublickey"],
                     identities=[{"name": "alice", "vpn": "openvpn", "csr_source": "salt://svs-identities/alice.csr",
                                  "client_host": "laptop-01"},
                                 {"name": "bob", "state": "revoked", "reason": "keyCompromise"},
                                 {"name": "x; rm -rf /", "vpn": "openvpn"}],
                     secrets={"pki_root_passphrase": "ENC"})
    n += scenario("confirmed", debian, p2, [
        ("svs/openssh.sls", r"SVS_CONFIRM_CRITICAL=salt-vpn01.example.net-openssh SVS_OP_ID=salt-vpn01.example.net-openssh "),
        ("svs/users.sls", r"--create-client alice --vpn openvpn --yes --csr /var/lib/stunnel-vpn-ssh/inbox/alice.csr --client-host laptop-01"),
        ("svs/users.sls", r"--revoke-client bob --reason keyCompromise --yes"),
        ("svs/users.sls", r"svs-identity-3-invalid"),
        ("svs/pki.sls", r"contents_pillar: svs:secrets:pki_root_passphrase"),
        ("svs/pki.sls", r"SVS_PKI_ROOT_PASSFILE=/root/.svs-pki-root-pass"),
        ("svs/backup.sls", r"SVS_BACKUP_AGE_RECIPIENTS=age1examplepublickey"),
    ])
    # 3. invalid configuration is refused, unsupported family refused, non-PKI minion has no identities
    p3 = copy.deepcopy(p2)
    p3["svs"]["config"] = {"pki.conf": {"PKI_ORG": "$(id)", "bad_key": "x"}, "../x": {"A": "1"}}
    other = {"id": "edge", "os": "Gentoo", "os_family": "Gentoo", "roles": ["vpn-server"]}
    n += scenario("invalid", other, p3, [
        ("svs/init.sls", r"invalid configuration in pillar svs:config:pki.conf: bad_key, PKI_ORG"),
        ("svs/init.sls", r"invalid configuration in pillar svs:config:\.\./x"),
        ("svs/packages.sls", r"svs-prerequisites-unsupported"),
    ])
    check("create-client" not in render(env_for(other, p3), "svs/users.sls"), "[invalid] identities rendered on a non-PKI minion")
    # pillar files and the gpg example
    for f in glob.glob(os.path.join(PILLAR, "**", "*.sls*"), recursive=True):
        text = open(f).read()
        if f.endswith(".example"):
            check(text.startswith("#!yaml|gpg"), f"{f}: must use the gpg renderer")
        yaml.safe_load(text)
        n += 1
    # secret scan on every IaC file
    scanned = 0
    for f in glob.glob(os.path.join(ROOT, "**", "*"), recursive=True) + glob.glob(os.path.join(ROOT, "..", "ansible", "**", "*"), recursive=True):
        if os.path.isfile(f):
            scanned += 1
            text = open(f, errors="replace").read()
            for pat in SECRET_PATTERNS:
                for m in pat.finditer(text):
                    failures.append(f"possible plaintext secret in {f}: {m.group(0)[:40]}")
    print(f"rendered/parsed: {n}  files scanned for secrets: {scanned}")
    print("NOTE: salt-call itself was NOT executed (Salt is not packaged in Debian 13).")
    if failures:
        print("FAILURES:\n  " + "\n  ".join(failures))
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
