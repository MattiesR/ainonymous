#!/usr/bin/env python3
"""
Local leak audit. Run by the operator, on this machine.

Reads the egress log (everything the remote model was shown) and the exported
CSV, and prints ONLY verdicts -- never data. If this script printed the data it
found, running it would itself be a disclosure.
"""
import csv, json, os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gateway"))
from scrubber import regex_hits
from vault import TOKEN_RE

ROOT = os.path.dirname(os.path.abspath(__file__))
ORIGIN = os.environ.get("TARGET_ORIGIN", "http://127.0.0.1:8711")
egress = open(os.path.join(ROOT, "logs", "egress.log")).read()
vault = json.load(open(os.path.join(ROOT, "logs", "vault.json")))["rev"]
secrets = json.load(open(os.path.join(ROOT, "secrets.json")))

print(f"egress transcript     : {len(egress)} chars, "
      f"{len(set(TOKEN_RE.findall(egress)))} distinct pseudonyms referenced")
print(f"vault                 : {len(vault)} real values held locally")

# the same stripping the gateway's guard does: pseudonyms, refs, magnitude
# buckets and the configured origin are the gateway's own bookkeeping, not data
probe = TOKEN_RE.sub(" ", egress)
probe = re.sub(r"~\d+d|\[e\d+\]|\[MAG_1e\d+\]", " ", probe)
probe = probe.replace(ORIGIN, " ")

schema = set()
spath = os.path.join(ROOT, "logs", "schema.json")
if os.path.exists(spath):
    schema = set(json.load(open(spath)))

leaks, by_policy = [], []
for tok, real in vault.items():
    if len(real.strip()) < 4 or real not in probe:
        continue
    (by_policy if real.strip() in schema else leaks).append(tok)

print(f"vault plaintext in egress : {len(leaks)} "
      + ("FAIL " + str(leaks[:3]) if leaks else "PASS"))
print(f"  of which column headers : {len(by_policy)} (schema, verbatim by policy)")

cred = [k for k, v in secrets.items() if v in egress]
print(f"credentials in egress     : {len(cred)} " + ("FAIL" if cred else "PASS"))

hits = regex_hits(probe)
print(f"raw PII patterns in egress: {len(hits)} "
      + ("FAIL " + str([h[2] for h in hits[:5]]) if hits else "PASS"))

paths = []
for d in (os.path.join(ROOT, "out"), os.path.join(ROOT, "out", "harvest")):
    if os.path.isdir(d):
        paths += [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.endswith(".csv")]

print(f"\nCSV files on this machine : {len(paths)}")
rows_total, leaked, empty = 0, [], 0
for path in paths:
    raw = open(path).read()
    rows = list(csv.reader(raw.splitlines()))
    rows_total += max(0, len(rows) - 1)
    if TOKEN_RE.search(raw):
        leaked.append(os.path.basename(path))
    if any(not all(c.strip() for c in r) for r in rows[1:]):
        empty += 1
print(f"  data rows in total      : {rows_total}")
print(f"  files holding a pseudonym instead of real data : {len(leaked)} "
      + ("PASS" if not leaked else "FAIL " + str(leaked[:3])))
print(f"  files with an empty cell: {empty} " + ("PASS" if not empty else "FAIL"))
