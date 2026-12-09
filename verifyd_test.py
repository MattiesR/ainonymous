#!/usr/bin/env python3
"""
The verifier is a separate process. These are the properties that buys.

1. It refuses a message with a word of unknown provenance, and passes a clean
   one. (The same contract verify_test.py holds the module to, across a socket.)
2. **The caller cannot widen the whitelist.** The old in-process version was
   handed the approved set by the encoder, so a bookkeeping bug there was
   enough to let anything through. The op takes a payload and nothing else; a
   caller that sends `approved` or `tokens` anyway is ignored.
3. **It fails closed.** Kill the verifier and the client returns a refusal, not
   the payload. A check that becomes optional when it crashes is optional.
4. **Its verdicts reach the ledger whether or not the caller cooperates**,
   because the verifier records them itself, through the vault that owns the
   chain.
"""
import json, os, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))

TMP = tempfile.mkdtemp()
VSOCK = os.path.join(TMP, "v.sock")
VAULT = os.path.join(TMP, "vault.sock")
LED = os.path.join(TMP, "ledger.jsonl")

# its own ledger, schema and vocabulary: a suite that writes into the live
# ones adds a second writer to a single-writer chain, and an empty schema is
# also the honest starting point for a whitelist test
env = dict(os.environ, VAULT_SOCK=VAULT, VERIFY_SOCK=VSOCK,
           VAULT_PATH=os.path.join(TMP, "vault.json"),
                  LEDGER_PATH=LED, SCHEMA_PATH=os.path.join(TMP, "schema.json"),
           VOCAB_PATH=os.path.join(TMP, "vocabulary.json"),
           TARGET_ORIGIN="http://127.0.0.1:8711")
os.environ.update(env)

from vaultclient import VaultClient          # noqa: E402
from verifyclient import VerifyClient, UNREACHABLE   # noqa: E402

fails = 0


def check(name, cond, note=""):
    global fails
    fails += 0 if cond else 1
    print(f"  {'PASS' if cond else 'FAIL'}  {name:46s} {note}")


print("the verifier as its own process")
vault = VaultClient(VAULT)
tok = vault.token_for("PERSON", "Ingrid Vandenberghe")
ver = VerifyClient(VSOCK, env={"VAULT_SOCK": VAULT})
time.sleep(0.5)

st = ver.stats()
check("it is answering", bool(st), f"lexicon {st.get('lexicon')} words")
check("it fetched the pseudonyms from the vault itself",
      st.get("tokens", 0) >= 1, f"{st.get('tokens')} token(s)")

seg = vault.token_for("PATHSEG", "clinical")
clean = f"[e1] link  '«Home»'  -> /{seg}\n[e2] td  {tok}"
text, ok, rep = ver.check(clean)
check("a clean message passes", ok and text == clean,
      "" if ok else f"refused: {(rep or {}).get('problems')}")

dirty = "[e2] td  Ingrid Vandenberghe"
text, ok, rep = ver.check(dirty)
check("plaintext is refused", not ok and "Ingrid" not in text,
      "and the refusal does not quote it")

# 2. the caller cannot widen the whitelist
rep = ver._call(op="check", payload=dirty,
                approved=["Ingrid", "Vandenberghe"],
                tokens=["Ingrid"], extra_ok=["Ingrid"], origin="Ingrid")
check("a caller-supplied whitelist is ignored", not rep.get("ok"),
      "no parameter can widen it")

# 4. the verdict is in the ledger, recorded by the verifier
time.sleep(0.3)
recs = [json.loads(l) for l in open(LED)] if os.path.exists(LED) else []
mine = [r for r in recs if r.get("ev") == "verdict" and r.get("by") == "verifyd"]
check("the verifier records its own verdicts", len(mine) >= 3,
      f"{len(mine)} verdict record(s) from verifyd")

# 3. fail closed
pid = int(open(VSOCK + ".pid").read().strip())
os.kill(pid, 15)
time.sleep(0.7)
os.unlink(VSOCK)
text, ok, rep = ver.check(clean)
check("it fails closed when killed", not ok and text == UNREACHABLE,
      "the payload is not returned")
check("the refused payload is nowhere in the answer", tok not in text)

vault.close()
shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{'PASS' if not fails else 'FAIL'}: {fails} failing check(s)")
raise SystemExit(1 if fails else 0)
