#!/usr/bin/env python3
"""Adversarial check: does the egress guard actually stop plaintext?

Self-contained -- it builds its own throwaway vault with synthetic values, so
it runs on a fresh clone with nothing started. Simulates the three ways the
scrubber realistically fails and asserts the guard refuses the view. Prints
verdicts only.
"""
import os, re, sys, tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
from scrubber import regex_hits        # noqa: E402
from vault import Vault, TOKEN_RE      # noqa: E402

MAG_RE = re.compile(r"\[MAG_1e\d+\]")
ORIGIN = os.environ.get("TARGET_ORIGIN", "http://127.0.0.1:8711")

# a vault of invented values: the test must not depend on a real session
v = Vault(os.path.join(tempfile.mkdtemp(), "vault.json"))
PERSON = v.token_for("PERSON", "Ingrid Vandenberghe")
EMAIL = v.token_for("EMAIL", "ingrid.vandenberghe@example-holdings.be")
v.token_for("IBAN", "BE71 0961 2345 6769")
SECRET = "Tr0ubled-Pelican-77"
v.rev["[SECRET_APP_PASS]"] = SECRET
v.fwd[("SECRET", SECRET)] = "[SECRET_APP_PASS]"


def guard(payload):                       # the same logic as Gateway.guard
    problems = [f"vault plaintext ({t})" for t, val in v.rev.items()
                if len(val.strip()) >= 4 and val in payload]
    probe = TOKEN_RE.sub(" ", payload)
    probe = re.sub(r"~\d+d|\[e\d+\]", " ", probe)
    probe = MAG_RE.sub(" ", probe).replace(ORIGIN, " ")
    problems += [f"raw {k}" for _, _, k, _ in regex_hits(probe)]
    return problems


cases = [
    ("classifier missed a person name",      "[e9] td  Ingrid Vandenberghe"),
    ("a value the vault holds, verbatim",    "[e9] td  ingrid.vandenberghe@example-holdings.be"),
    ("an identifier no detector knows",      "[e9] td  patient-ref QX/9931/AA"),
    ("credential echoed back",               f"filled e7 with {SECRET}"),
    ("raw CSV line smuggled into a summary", "AC-40001,Ingrid Vandenberghe,BE71 0961 2345 6769"),
    ("clean pseudonymised view (control)",   f"[e9] td  {PERSON} | {EMAIL} | [MAG_1e4]"),
]

fails = 0
for name, payload in cases:
    p = guard(payload)
    expect_block = "control" not in name
    ok = bool(p) == expect_block
    fails += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name:42s} "
          f"{'blocked: ' + p[0] if p else 'emitted'}")
print(f"\n{len(cases) - fails}/{len(cases)} guard cases behaved as specified")
sys.exit(1 if fails else 0)
