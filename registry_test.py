#!/usr/bin/env python3
"""
Approval belongs with the key.

The verifier is a whitelist, and the words it lets through are the literals
the registry approved. While the registry lived in the encoder, that set was
in the end whatever the encoder had written into schema.json -- so the
component the whitelist constrains was also the component that granted the
exemptions. The registry moved into the vault process. These are the
properties that is supposed to buy, stated as checks:

1. the vault decides, and answers with the literal or with a pseudonym;
2. the registry's rules are enforced there, not re-implemented here;
3. the encoder has no op that adds a word to the whitelist -- not `approve`,
   not `allow_words`, not an extra argument on `consider`;
4. it cannot move the target origin either, which is the one literal that
   crosses by definition;
5. the verifier gets the whitelist from the vault, so a word the vault never
   approved is refused even if it is sitting in schema.json on disk.
"""
import json, os, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))

TMP = tempfile.mkdtemp()
VAULT = os.path.join(TMP, "vault.sock")
VSOCK = os.path.join(TMP, "verify.sock")
SCHEMA = os.path.join(TMP, "schema.json")

os.environ.update(VAULT_SOCK=VAULT, VERIFY_SOCK=VSOCK,
                  VAULT_PATH=os.path.join(TMP, "vault.json"), LEDGER_PATH=os.path.join(TMP, "ledger.jsonl"),
                  SCHEMA_PATH=SCHEMA, VOCAB_PATH=os.path.join(TMP, "vocab.json"),
                  PENDING_PATH=os.path.join(TMP, "pending.json"),
                  TARGET_ORIGIN="http://127.0.0.1:8711",
                  VOCAB_CORROBORATE="2")

from vaultclient import VaultClient, VaultError      # noqa: E402
from verifyclient import VerifyClient                # noqa: E402

fails = 0


def check(name, cond, note=""):
    global fails
    fails += 0 if cond else 1
    print(f"  {'PASS' if cond else 'FAIL'}  {name:50s} {note}")


vault = VaultClient(VAULT)
ver = VerifyClient(VSOCK, env={"VAULT_SOCK": VAULT})
time.sleep(0.5)

print("the vault decides about a page literal")
text, ok = vault.consider("Ingrid Vandenberghe", "HEADER", "/d/clinical")
check("a person's name is not approved", not ok and text.startswith("["), text)
check("and the answer is a usable pseudonym", text in vault.tokens())

text, ok = vault.consider("case_id", "HEADER", "/d/clinical")
check("a machine-shaped literal waits for corroboration", not ok,
      f"first sighting -> {text}")
text, ok = vault.consider("case_id", "HEADER", "/d/finance")
check("and crosses once a second page shows it", ok and text == "case_id", text)

text, ok = vault.consider("reporter_email", "HEADER", "/d/clinical")
check("one sighting is not two", not ok, f"-> {text}")

print("\nthe encoder cannot grant itself an exemption")
for op, extra in (("approve", {"text": "Ingrid Vandenberghe"}),
                  ("allow_words", {"words": ["Ingrid Vandenberghe"]}),
                  ("add_schema", {"words": ["Ingrid Vandenberghe"]}),
                  ("origin", {"origin": "http://evil.example"}),
                  ("set_approved", {"words": ["Ingrid Vandenberghe"]})):
    try:
        vault.call(op, **extra)
        check(f"op {op!r} is refused", False, "the vault answered it")
    except VaultError as e:
        check(f"op {op!r} is refused", "unknown vault op" in str(e))

# an extra argument on the one op that does decide
r = vault.call("consider", text="Ingrid Vandenberghe", kind="HEADER",
               context="/x", approve=True, approved=True, force=True,
               schema=["Ingrid Vandenberghe"])
check("extra arguments on consider are ignored", not r["approved"], str(r)[:60])

print("\nthe verifier's whitelist comes from the vault, not from a file")
msg = "[e1] th  case_id"
text, ok, rep = ver.check(msg)
check("an approved literal crosses", ok and text == msg)

text, ok, rep = ver.check("[e2] th  reporter_email")
check("an unapproved one does not", not ok, "pending corroboration")

# hand-edit the file the old design trusted
on_disk = json.load(open(SCHEMA)) if os.path.exists(SCHEMA) else []
json.dump(sorted(set(on_disk) | {"reporter_email", "Ingrid Vandenberghe"}),
          open(SCHEMA, "w"))
text, ok, rep = ver.check("[e2] th  reporter_email")
check("writing the word into schema.json changes nothing", not ok,
      "the vault's answer is the authority")
text, ok, rep = ver.check("[e3] td  Ingrid Vandenberghe")
check("and a name in that file still does not cross", not ok)

print("\nthe operator's refusals outrank everything")
import time
REJ = os.path.join(TMP, "vocab-rejected.json")
json.dump(["case_id"], open(REJ, "w"))
os.utime(REJ, (time.time() + 1, time.time() + 1))
text, ok = vault.consider("case_id", "HEADER", "/d/clinical")
check("a word already approved can be withdrawn mid-session", not ok, text)
check("and the vault drops it from the approved set",
      "case_id" not in vault.approved())
text, ok, rep = ver.check("[e1] th  case_id")
check("so the verifier stops accepting it", not ok,
      "no restart, no redeploy")

vault.close()
ver.close()
for pidf in (VAULT + ".pid", VSOCK + ".pid"):
    if os.path.exists(pidf):
        try: os.kill(int(open(pidf).read().strip()), 15)
        except (OSError, ValueError): pass
shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{'PASS' if not fails else 'FAIL'}: {fails} failing check(s)")
raise SystemExit(1 if fails else 0)
