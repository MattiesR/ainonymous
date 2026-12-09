#!/usr/bin/env python3
"""
The vault, as its own process.

The proof of concept kept the pseudonym map inside the encoder, which meant
the one process that assembles the outbound message also held every real value
in its address space. A single formatting mistake there -- an f-string reaching
for the wrong attribute, a diagnostic that prints a dict -- is a disclosure.
Eleven of the leaks found in this project were of exactly that family.

So the map moves behind a socket, and the encoder gets an API narrow enough
that most of those mistakes become impossible rather than caught:

  token_for / known / kind_of / shapes / substitute   pseudonymise; no
                                                      plaintext comes back
  rehydrate        resolves structural pseudonyms so the gateway can build a
                   URL -- and REFUSES to resolve a [SECRET_*], always
  scan             "does this candidate message contain anything you hold?"
                   answered with token names, never with the values. The egress
                   guard used to pull the whole secret list into the encoder to
                   ask this; now it asks here.
  fill             types a credential into a page element. The vault does it
                   itself, over its own DevTools connection, and reads the
                   element's name and id from the live page rather than being
                   told them -- so the encoder can neither obtain the value nor
                   describe the field dishonestly to get past the policy.

What this does and does not buy: a separate address space, a narrow API, and
credential disclosure that the encoder cannot perform or forge. It is not a
privilege boundary by default -- same user, same machine, and anything running
as that user can read logs/vault.json. VAULT_UID is honoured when the daemon
is started with the privilege to drop to it; the ledger records which mode was
used, because an isolation claim that is silently not in force is worse than
none.
"""
import json, os, socket, sys, threading, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from vault import Vault, TOKEN_RE           # noqa: E402
from ledger import Ledger                   # noqa: E402

SOCK = os.environ.get("VAULT_SOCK",
    os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "privacy-vault.sock"))
VAULT_F = os.path.join(ROOT, "logs", "vault.json")
# overridable, because a test that writes into the operator's live ledger adds
# a second writer to a chain that permits exactly one -- which is how this was
# noticed: the suite broke the running session's chain
LEDGER_F = os.environ.get("LEDGER_PATH", os.path.join(ROOT, "logs", "ledger.jsonl"))
SECRET_RE = __import__("re").compile(r"\[SECRET_[A-Z0-9_]+\]")


class VaultService:
    def __init__(self, path=VAULT_F, ledger=None, attach=None):
        self.v = Vault(path)
        self.led = ledger
        self.attach = attach          # callable -> a CDP driver, or None
        self._br = None
        self.policy = {}
        self.origin = os.environ.get("TARGET_ORIGIN", "")
        self.lock = threading.Lock()

    # ---------- the credential path ----------
    def browser(self):
        if self._br is None and self.attach:
            self._br = self.attach()
        return self._br

    def load_secrets(self, secrets):
        """Install the operator's credentials and their binding policy.

        The values arrive once, at startup, from the operator's file -- read
        here, not in the encoder. The caller gets back token names only.
        """
        out = []
        for name, entry in (secrets or {}).items():
            if isinstance(entry, dict):
                val = entry.get("value", "")
                pol = {"fields": [f.lower() for f in entry.get("fields", [])],
                       "origins": entry.get("origins", [])}
            else:
                val, pol = entry, {"fields": [], "origins": []}
            tok = f"[SECRET_{name}]"
            self.v.rev[tok] = val
            self.v.fwd[("SECRET", val)] = tok
            self.policy[tok] = pol
            out.append(tok)
        self.v.save()
        if self.led:
            self.led.append("secrets_loaded", tokens=out,
                            bound=[t for t in out if self.policy[t]["fields"]])
        return {"tokens": out}

    def fill(self, ref, token):
        """Type a credential into a page element.

        The policy decision and the typing both happen here. The element's
        identity is read from the live page over this process's own DevTools
        connection: an earlier version had the gateway pass the field name it
        had read, which means the check was only as honest as the process the
        check exists to constrain.
        """
        real = self.v.rev.get(token)
        if real is None:
            return {"ok": False, "why": f"{token} is not a credential this vault holds"}
        pol = self.policy.get(token)
        why = ""
        if pol is not None:
            origins = pol.get("origins") or []
            if origins and self.origin not in origins:
                why = f"{token} is not permitted on this origin"
            fields = pol.get("fields") or []
            if not why and fields:
                br = self.browser()
                if br is None:
                    why = (f"{token} is bound to named fields, and the vault has no "
                           f"view of the page to check this one")
                else:
                    sel = json.dumps(f'[data-gwref="{ref}"]')
                    ident = br.js(
                        "(()=>{const e=document.querySelector(%s);"
                        "return e?JSON.stringify([e.name||'',e.id||'']):null;})()" % sel)
                    ident = json.loads(ident) if ident else None
                    if ident is None:
                        why = f"no element {ref}"
                    elif not any((x or "").lower() in fields for x in ident):
                        why = (f"{token} may only be typed into "
                               f"{len(fields)} nominated field(s); this is not one")
        if why:
            if self.led:
                self.led.append("secret_refused", token=token, ref=ref, why=why)
            return {"ok": False, "why": why}
        br = self.browser()
        if br is None:
            return {"ok": False, "why": "the vault has no page to type into"}
        br.fill(ref, real)
        if self.led:
            self.led.append("secret_typed", token=token, ref=ref,
                            value_digest=self.led.digest(real))
        return {"ok": True, "why": ""}

    # ---------- the pseudonym path ----------
    def handle(self, req):
        op = req.get("op")
        v = self.v
        if op == "token_for":
            tok = v.token_for(req["kind"], req["real"])
            if self.led and req.get("record", True):
                self.led.append("mint", token=tok, kind=req["kind"],
                                value_digest=self.led.digest(req["real"]))
            return {"token": tok}
        if op == "known":
            return {"token": v.known(req["real"])}
        if op == "kind_of":
            return {"kind": v.kind_of(req["real"])}
        if op == "shapes":
            return {"shapes": {k: list(x) for k, x in v.shapes().items()}}
        if op == "signatures":
            return {"signatures": {k: list(x) for k, x in v.signatures().items()}}
        if op == "substitute":
            text, hit = v.substitute_known(req["text"])
            return {"text": text, "hit": hit}
        if op == "rehydrate":
            # structural pseudonyms resolve; credentials never do. The gateway
            # needs a real URL to navigate to, and has no business needing a
            # password in order to render anything.
            held = SECRET_RE.findall(req["text"])
            # mask credential tokens out of the pattern's reach, resolve the
            # rest, then put them back exactly as they came in
            masked = SECRET_RE.sub(lambda m: "\x00" + m.group(0)[1:], req["text"])
            text = v.rehydrate(masked).replace("\x00", "[")
            if held and self.led:
                self.led.append("secret_rehydrate_refused", tokens=sorted(set(held)))
            return {"text": text, "refused": sorted(set(held))}
        if op == "scan":
            # the guard's question, answered without handing back the answers'
            # contents: which held values occur in this candidate message?
            probe = req["probe"]
            allow = set(req.get("allow") or [])
            hits = []
            for tok, real in v.rev.items():
                r = (real or "").strip()
                if len(r) >= 4 and r in probe and r not in allow:
                    hits.append(tok)
            return {"tokens": sorted(set(hits))}
        if op == "tokens":
            return {"tokens": sorted(v.rev)}
        if op == "count":
            return {"n": len(v.rev)}
        if op == "load_secrets":
            return self.load_secrets(req.get("secrets"))
        if op == "fill":
            return self.fill(req["ref"], req["token"])
        if op == "origin":
            self.origin = req["origin"]
            return {"ok": True}
        if op == "record":
            # The vault owns the ledger, for two reasons. A hash chain has
            # exactly one writer -- two processes appending to one file each
            # keep their own idea of the previous mac, and the chain breaks on
            # the first interleave, which is how this was found. And the
            # encoder should not hold the MAC key: a process that can forge
            # records can launder its own mistakes. So it asks for a record
            # and cannot write one.
            if not self.led:
                return {"ok": False}
            fields = dict(req.get("fields") or {})
            for k, text in (req.get("digest") or {}).items():
                fields[k] = self.led.digest(text)
            self.led.append(req["ev"], **fields)
            return {"ok": True}
        if op == "ledger_status":
            import ledger as _l
            n, probs = _l.verify(LEDGER_F, key=self.led.key if self.led else None)
            return {"records": n, "problems": probs,
                    "head": self.led.head() if self.led else None}
        if op == "ping":
            return {"ok": True, "isolated": os.getuid() != req.get("uid")}
        return {"error": f"unknown vault op: {op}"}


def serve(service=None, sock=SOCK):
    led = Ledger(LEDGER_F)
    if service is None:
        def attach():
            from browser import Browser
            return Browser.attach()
        service = VaultService(ledger=led, attach=attach)
    uid = os.environ.get("VAULT_UID")
    if uid:
        try:
            os.setgid(int(uid)); os.setuid(int(uid))
            led.append("vault_started", mode="dropped_privilege", uid=os.getuid())
        except (PermissionError, OSError) as e:
            # fail loudly: a claimed boundary that is not in force is the worst
            # of the three outcomes
            raise SystemExit(f"VAULT_UID={uid} requested but could not be adopted: {e}")
    else:
        led.append("vault_started", mode="same_user", uid=os.getuid())
    if os.path.exists(sock):
        os.unlink(sock)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock)
    os.chmod(sock, 0o600)
    srv.listen(16)
    # pid beside the socket: the gateway spawns this process, and a test that
    # terminates the gateway must be able to stop it too without pkill, which
    # on this machine has matched the calling shell and killed the session
    open(sock + ".pid", "w").write(str(os.getpid()))
    print("vault ready", flush=True)
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            break
        threading.Thread(target=_conn, args=(service, c), daemon=True).start()


def _conn(service, c):
    """One long-lived connection, newline-delimited JSON both ways."""
    f = c.makefile("rwb")
    try:
        for line in f:
            if not line.strip():
                continue
            try:
                req = json.loads(line)
                with service.lock:
                    rep = service.handle(req)
            except Exception:
                rep = {"error": traceback.format_exc(limit=2)[-300:]}
            f.write((json.dumps(rep) + "\n").encode())
            f.flush()
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        try: c.close()
        except Exception: pass


if __name__ == "__main__":
    serve()
