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
* sources the whitelist itself, from the vault: pseudonyms and approved
  literals both, over the vault's own socket. The caller passes the candidate
  message and nothing else -- there is no parameter with which to say "also
  allow these words";
* records its own verdicts in the audit ledger, through the vault that owns it,
  so a verdict cannot be omitted by the process being judged;
* fails closed. If this process is unreachable, the client refuses to emit. A
  verifier that is optional when it crashes is optional;
* takes the target origin from its own configuration. It used to accept it over
  the socket from the encoder, and the origin is part of the whitelist -- the
  one word that crosses verbatim by definition.

The first version of this read the approved literals from logs/schema.json,
which the encoder wrote -- so the whitelist was still, at one remove, whatever
the encoder had written down. The registry moved into the vault (§3.21) and
this asks the vault instead. Nothing on the model-facing side of the boundary
can now widen the set of words that may cross: not in band, not through a
file.

If the vault cannot be reached there is no whitelist, so every message is
refused. That is the correct failure: a verifier with an empty whitelist is
useless, and a verifier with an unverified one is worse.
"""
import json, os, socket, sys, threading, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from verify import verify, LEXICON          # noqa: E402
import config                               # noqa: E402

SOCK = os.environ.get("VERIFY_SOCK",
    os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "privacy-verify.sock"))
VAULT_SOCK = os.environ.get("VAULT_SOCK",
    os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "privacy-vault.sock"))
SCHEMA_F = os.environ.get("SCHEMA_PATH", os.path.join(ROOT, "logs", "schema.json"))
VOCAB_F = os.environ.get("VOCAB_PATH", os.path.join(ROOT, "logs", "vocabulary.json"))
ORIGIN = config.ORIGIN
MAX_PROSE_RUN = config.MAX_PROSE_RUN
MAX_PROSE_WORDS = config.MAX_PROSE_WORDS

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
        """Literals the vault's registry let through. Asked every time.

        A render can approve a literal halfway through a page, and the next
        line of the same message has to be checkable against it -- so this is
        not cached beyond the call. It is a local socket; correctness is worth
        more than the microseconds.
        """
        if self.vault is None:
            return set()
        try:
            return self.vault.approved()
        except Exception:
            return set()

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
    if vault is not None:
        # every process records the configuration it loaded: a disagreement
        # about the origin is otherwise invisible and expensive (§3.21)
        try:
            vault.record("verifier_started", **config.summary())
        except Exception:
            pass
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
