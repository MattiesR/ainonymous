#!/usr/bin/env python3
"""
The verifier, as its own process -- and the thing that produces the outbound
bytes.

Moving the check to the connection boundary (finding 3.15) made it impossible
for a command to return without being checked. It did not make it impossible
for the *encoder* to get the check wrong, because the check still ran inside
the encoder: same address space, same exception handling, and -- worse -- the
whitelist arrived as an argument. The encoder passed in which tokens the vault
had minted and which literals the registry had approved, so a bug in that
bookkeeping widened the whitelist on the spot. A whitelist supplied by the
party it constrains is a formality.

So this process:

* owns `verify()` and returns either the approved payload or a refusal. The
  gateway does not get the payload back and then decide; it gets the answer;
* sources the whitelist itself. Pseudonyms come from the vault over the vault's
  own socket; approved literals are read from the registry and schema files on
  disk. The caller passes the candidate message and nothing else -- there is no
  parameter with which to say "also allow these words";
* records its own verdicts in the audit ledger, through the vault that owns it,
  so a verdict cannot be omitted by the process being judged;
* fails closed. If this process is unreachable, the client refuses to emit. A
  verifier that is optional when it crashes is optional.

What remains out of reach without more moving: the registry *approves* literals
in the encoder, and this process reads the result. A compromised encoder could
write words into logs/schema.json. Reading from disk rather than from the
caller removes the in-band version of that attack (and the whole class of
bookkeeping bugs, which is what actually bites us); closing it properly means
moving the registry behind the vault, which is noted in the plan.
"""
import json, os, socket, sys, threading, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from verify import verify, LEXICON          # noqa: E402

SOCK = os.environ.get("VERIFY_SOCK",
    os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "privacy-verify.sock"))
VAULT_SOCK = os.environ.get("VAULT_SOCK",
    os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "privacy-vault.sock"))
SCHEMA_F = os.environ.get("SCHEMA_PATH", os.path.join(ROOT, "logs", "schema.json"))
VOCAB_F = os.environ.get("VOCAB_PATH", os.path.join(ROOT, "logs", "vocabulary.json"))
ORIGIN = os.environ.get("TARGET_ORIGIN", "http://127.0.0.1:8711")
MAX_PROSE_RUN = int(os.environ.get("MAX_PROSE_RUN", "8"))
MAX_PROSE_WORDS = int(os.environ.get("MAX_PROSE_WORDS", "0"))

REFUSAL = ("!! VERIFIER REJECTED -- the message contained words of unknown "
           "provenance, so none of it was sent.")


class Verifier:
    def __init__(self, vault=None, origin=ORIGIN):
        self.vault = vault
        self.origin = origin
        self.rejected = 0
        self.checked = 0
        self.prose_words = 0
        self._disk = (None, set())

    # ---------- the whitelist, sourced here ----------
    def approved(self):
        """Literals a human-reviewed registry let through, read from disk.

        Cached on mtime: a render can approve a literal mid-page, and the next
        line of the same message must be checkable against it.
        """
        stamp = tuple(os.path.getmtime(f) if os.path.exists(f) else 0
                      for f in (SCHEMA_F, VOCAB_F))
        if stamp == self._disk[0]:
            return self._disk[1]
        out = set()
        for f in (SCHEMA_F, VOCAB_F):
            if not os.path.exists(f):
                continue
            try:
                d = json.load(open(f))
            except Exception:
                continue
            if isinstance(d, list):
                out |= {x for x in d if isinstance(x, str)}
        self._disk = (stamp, out)
        return out

    def tokens(self):
        if self.vault is None:
            return set()
        return set(self.vault.tokens())

    def check(self, payload):
        self.checked += 1
        problems, prose = verify(payload, self.tokens(), self.approved(),
                                 self.origin, max_prose_run=MAX_PROSE_RUN,
                                 max_prose_words=MAX_PROSE_WORDS)
        self.prose_words = sum(len(r.split()) for r in prose)
        if not problems:
            self._record("accepted", prose_words=self.prose_words)
            return {"ok": True, "text": payload, "problems": [],
                    "prose_words": self.prose_words, "rejected": self.rejected}
        self.rejected += 1
        self._record("rejected", problems=len(problems),
                     lines=sorted({ln for ln, _ in problems}))
        return {"ok": False,
                # the refusal names the line and the length, never the word: a
                # diagnostic that quotes what it refused is a disclosure with
                # extra steps. The operator's copy, with the words, goes to
                # the local log via the gateway.
                "text": REFUSAL + "\n   " + "\n   ".join(
                    f"line {ln}: <{len(w)} chars>" for ln, w in problems[:6]),
                "problems": [[ln, w] for ln, w in problems[:6]],
                "prose_words": self.prose_words, "rejected": self.rejected}

    def _record(self, verdict, **fields):
        if self.vault is None:
            return
        try:
            self.vault.record("verdict", verdict=verdict, by="verifyd", **fields)
        except Exception:
            pass

    def handle(self, req):
        op = req.get("op")
        if op == "check":
            return self.check(req.get("payload") or "")
        if op == "origin":
            self.origin = req["origin"]
            return {"ok": True}
        if op == "lexicon":
            # the guard asks for this: a word that is part of the gateway's own
            # reviewed voice cannot be treated as a page disclosure, and one
            # source of truth for that list is better than two copies
            return {"words": sorted(LEXICON)}
        if op == "stats":
            return {"checked": self.checked, "rejected": self.rejected,
                    "prose_words": self.prose_words,
                    "lexicon": len(LEXICON), "approved": len(self.approved()),
                    "tokens": len(self.tokens())}
        return {"error": f"unknown verifier op: {op}"}


def serve(sock=SOCK):
    vault = None
    try:
        from vaultclient import VaultClient
        # do NOT spawn one: the verifier attaches to the vault the gateway
        # already started, and if there is none it says so rather than
        # inventing a second vault with an empty token set -- which would
        # accept every pseudonym as unknown and refuse every message, or worse
        vault = VaultClient(VAULT_SOCK, spawn=False)
    except Exception:
        print("verifier: no vault to ask for pseudonyms", file=sys.stderr, flush=True)
    v = Verifier(vault=vault)
    if os.path.exists(sock):
        os.unlink(sock)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock)
    os.chmod(sock, 0o600)
    srv.listen(16)
    open(sock + ".pid", "w").write(str(os.getpid()))
    print("verifier ready", flush=True)
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            break
        threading.Thread(target=_conn, args=(v, c), daemon=True).start()


def _conn(v, c):
    f = c.makefile("rwb")
    try:
        for line in f:
            if not line.strip():
                continue
            try:
                rep = v.handle(json.loads(line))
            except Exception:
                # even an internal failure must not come back as "fine"
                rep = {"ok": False, "text": REFUSAL + "\n   the verifier failed",
                       "problems": [], "error": traceback.format_exc(limit=2)[-200:]}
            f.write((json.dumps(rep) + "\n").encode())
            f.flush()
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        try: c.close()
        except Exception: pass


if __name__ == "__main__":
    serve()
