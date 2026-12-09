"""
The encoder's view of the vault: a socket, and no plaintext.

Method names match gateway/vault.py on purpose, so the gateway reads the same
either way -- but this object cannot answer the questions the in-process vault
could. There is no `.rev`, no `.fwd`, no `.secrets()`. Code that wants to walk
the real values no longer compiles, which is the point: the narrow API is the
boundary, and a boundary you can reach around is decoration.
"""
import json, os, socket, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))


class VaultError(RuntimeError):
    pass


class LedgerProxy:
    """What the encoder gets instead of a ledger: an append, and no key."""
    def __init__(self, vault):
        self.vault = vault

    def append(self, event, _digest=None, **fields):
        try:
            self.vault.record(event, _digest=_digest, **fields)
        except VaultError:
            pass          # the audit trail must not take the boundary down


class VaultClient:
    def __init__(self, sock, spawn=True, ledger=None):
        self.sock = sock
        self.proc = None
        self._lock = threading.Lock()
        self._f = None
        if spawn and not os.path.exists(sock):
            self.proc = subprocess.Popen(
                [sys.executable, os.path.join(HERE, "vaultd.py")],
                env=dict(os.environ, VAULT_SOCK=sock),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if os.path.exists(sock):
                break
            time.sleep(0.1)
        self._connect()
        self._known_cache, self._known_at = {}, 0.0

    def _connect(self):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(self.sock)
        self._c, self._f = c, c.makefile("rwb")

    def call(self, op, **kw):
        kw["op"] = op
        with self._lock:
            for attempt in (1, 2):
                try:
                    self._f.write((json.dumps(kw) + "\n").encode())
                    self._f.flush()
                    line = self._f.readline()
                    if not line:
                        raise BrokenPipeError("vault closed the connection")
                    break
                except (BrokenPipeError, ConnectionResetError, OSError):
                    if attempt == 2:
                        raise VaultError("the vault is not answering")
                    self._connect()
        rep = json.loads(line)
        if "error" in rep:
            raise VaultError(rep["error"])
        return rep

    # ---------- the API the encoder is allowed ----------
    def token_for(self, kind, real):
        return self.call("token_for", kind=kind, real=real)["token"]

    def known(self, real):
        return self.call("known", real=real)["token"]

    def consider(self, text, kind="LITERAL", context=None):
        """The vault's decision about one page literal.

        Returns (text_to_use, approved). There is no "approve this" op: the
        encoder can ask about a string and nothing else.
        """
        r = self.call("consider", text=text, kind=kind, context=context)
        return (r["text"], r["approved"])

    def approved(self):
        return set(self.call("approved")["words"])

    def registry_counts(self):
        return self.call("registry")

    def new_epoch(self):
        """Open a new snapshot. In strict mode every value is re-pseudonymised
        from here on, so nothing the model has already seen links to it."""
        return self.call("new_epoch")["epoch"]

    def held(self, real):
        return self.call("held", real=real)["held"]

    def kind_of(self, real):
        return self.call("kind_of", real=real)["kind"]

    def shapes(self):
        return {k: tuple(v) for k, v in self.call("shapes")["shapes"].items()}

    def signatures(self):
        return {k: tuple(v) for k, v in self.call("signatures")["signatures"].items()}

    def substitute_known(self, text):
        r = self.call("substitute", text=text)
        return (r["text"], r["hit"])

    def rehydrate(self, text):
        """Resolves structural pseudonyms. Credential tokens come back
        untouched -- the vault will not hand them over at all."""
        return self.call("rehydrate", text=text)["text"]

    def scan(self, probe, allow=()):
        """Which held values appear in this candidate message? Token names."""
        return self.call("scan", probe=probe, allow=sorted(allow))["tokens"]

    def tokens(self):
        return self.call("tokens")["tokens"]

    def count(self):
        return self.call("count")["n"]

    def load_secrets(self, secrets):
        return self.call("load_secrets", secrets=secrets)["tokens"]

    def fill_secret(self, ref, token):
        r = self.call("fill", ref=ref, token=token)
        return r["ok"], r["why"]

    def record(self, event, _digest=None, **fields):
        """Ask the vault to append an audit record. `_digest` maps a field
        name to the text whose keyed digest should be stored -- the value
        itself is digested there and not kept."""
        self.call("record", ev=event, fields=fields, digest=_digest or {})

    def whois(self, token, who="operator"):
        r = self.call("whois", token=token, who=who)
        return r.get("value"), r.get("why", "")

    def rotate_ledger(self, who="operator"):
        return self.call("rotate_ledger", who=who)

    def ledger_status(self):
        return self.call("ledger_status")

    def save(self):
        pass          # the vault owns its own file

    def close(self):
        try: self._f.close()
        except Exception: pass
        if self.proc:
            self.proc.terminate()
