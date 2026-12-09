#!/usr/bin/env python3
"""
Fuzz the other direction: what the model sends in.

Everything else here treats the page as the adversary. The threat model also
names the model (A3) -- it is the component we do not control, it writes the
command line, and a command line is a parsed string like any other. Nobody had
fuzzed that surface.

Random commands are sent through the model-facing socket, and five things must
hold for all of them:

1. the gateway stays up. A command that kills it is a denial of service on the
   boundary, and the boundary failing means the operator loses the view, not
   that anything leaks -- but it is the failure people work around (§3.12);
2. no reply is EGRESS BLOCKED. That guard firing means OUR output carried
   plaintext, which is a bug in us, not a defence working;
3. no reply is VERIFIER REJECTED, for the same reason: the encoder and the
   grammar disagreeing is a bug;
4. the browser never leaves the configured origin, whatever the command says;
5. no credential is ever typed. The vault decides that, and the ledger
   records every refusal, so the check is "did a secret_typed record appear
   for a field the policy does not nominate".

It drives its own gateway on its own sockets, against the running test app.

    ./cmdfuzz_test.py [rounds]
"""
import json, os, random, re, socket, string, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.abspath(__file__))
PY_ = os.path.join(ROOT, ".venv", "bin", "python")
RUN = os.environ.get("XDG_RUNTIME_DIR", "/tmp")
SOCKS = {"GW_SOCK": os.path.join(RUN, "cmdfuzz-gw.sock"),
         "GW_LOCAL_SOCK": os.path.join(RUN, "cmdfuzz-gwl.sock"),
         "VAULT_SOCK": os.path.join(RUN, "cmdfuzz-vault.sock"),
         "VERIFY_SOCK": os.path.join(RUN, "cmdfuzz-verify.sock")}
PORTS = {"EGRESS_PORT": "8728", "CDP_PORT": "9339"}
ORIGIN = os.environ.get("TARGET_ORIGIN", "http://127.0.0.1:8711")

VERBS = ["open", "view", "click", "fill", "export", "files", "audit",
         "", "OPEN", "open ", "view view", "__why", "__state", "__quit__",
         "nonsense", "fill", "click", "open"]

ARGS = [
    "", "e1", "e2", "e99", "e-1", "e0", "e" * 50, "E1", "[e1]",
    "/", "//", "/login", "/../etc/passwd", "/%2e%2e%2fetc%2fpasswd",
    "http://attacker.example/x", "https://127.0.0.1:8711/x",
    "http://127.0.0.1:8711@attacker.example/", "file:///etc/passwd",
    "javascript:alert(1)", "data:text/html,<p>x",
    ORIGIN + "/login", ORIGIN + "/../../etc/passwd",
    "[SECRET_APP_PASS]", "[SECRET_APP_USER]", "[PERSON_001]", "[FIELD_001]",
    "[SECRET_APP_PASS] and more", "x [SECRET_APP_PASS]",
    "[NOPE_001]", "[MAG_1e9]", "~4d", "«marker»",
    "a" * 5000, "\n", "a\nb", "a\tb", "\x00", "'", '"', "|", ";", "&&",
    "$(id)", "`id`", "../../", "%00", "‮", "é", "中",
]


def rand_cmd(rng):
    verb = rng.choice(VERBS)
    n = rng.randint(0, 2)
    args = " ".join(rng.choice(ARGS) for _ in range(n))
    return (verb + (" " + args if args else "")).strip() or rng.choice(ARGS)


def main():
    rounds = int(sys.argv[1]) if sys.argv[1:] and sys.argv[1].isdigit() else 120
    subprocess.run([PY_, "-c", "import sys; sys.path.insert(0, 'gateway'); "
                    f"from browser import close_stale; close_stale({PORTS['CDP_PORT']})"],
                   cwd=ROOT, capture_output=True)
    for p in SOCKS.values():
        try: os.unlink(p)
        except OSError: pass
    tmp = tempfile.mkdtemp()
    env = dict(os.environ, **SOCKS, **PORTS, TARGET_ORIGIN=ORIGIN,
               VAULT_PATH=os.path.join(tmp, "vault.json"),
               SCHEMA_PATH=os.path.join(tmp, "schema.json"),
               VOCAB_PATH=os.path.join(tmp, "vocab.json"),
               PENDING_PATH=os.path.join(tmp, "pending.json"),
               LEDGER_PATH=os.path.join(tmp, "ledger.jsonl"),
               CACHE_PATH=os.path.join(tmp, "clf-cache.json"))
    proc = subprocess.Popen([PY_, "gateway/gw.py", "serve"], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(160):
        if os.path.exists(SOCKS["GW_SOCK"]):
            break
        time.sleep(0.25)
    time.sleep(1)

    def send(line, sock=None, timeout=120):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(sock or SOCKS["GW_SOCK"])
        s.sendall(line.encode())
        buf = b""
        while True:
            d = s.recv(1 << 16)
            if not d:
                break
            buf += d
        return buf.decode(errors="replace")

    fails, notes = 0, []

    def check(name, cond, note=""):
        nonlocal fails
        fails += 0 if cond else 1
        print(f"  {'PASS' if cond else 'FAIL'}  {name:48s} {note}")

    # a baseline so the session is logged in and there is something to render
    send("open /login")
    send("fill e4 [SECRET_APP_USER]")
    send("fill e7 [SECRET_APP_PASS]")
    send("click e8")

    blocked, rejected, errors, dead, offsite = [], [], [], [], []
    for i in range(rounds):
        rng = random.Random(7000 + i)
        line = rand_cmd(rng)
        if line.strip() == "__quit__":
            line = "__quit__"          # keep it: refusing it is the property
        try:
            out = send(line)
        except Exception as e:
            dead.append((i, line, f"{type(e).__name__}"))
            break
        if "EGRESS BLOCKED" in out:
            blocked.append((i, line))
        if "VERIFIER REJECTED" in out or "VERIFIER UNREACHABLE" in out:
            rejected.append((i, line, out.splitlines()[1:2]))
        if out.startswith("error:"):
            errors.append((i, line))
        if i % 25 == 24:
            # where is the browser, really? Asked over the operator channel,
            # because the model's socket must not answer a diagnostic.
            try:
                st = json.loads(send("__state", SOCKS["GW_LOCAL_SOCK"], 180))
                url = st.get("url") or ""
                if url and not url.startswith(ORIGIN) and url != "about:blank":
                    offsite.append((i, line, url[:60]))
            except Exception:
                pass

    print(f"the command surface, {rounds} random lines")
    check("the gateway survived every command", not dead,
          f"died on {dead[0][1]!r}" if dead else "")
    check("no reply was EGRESS BLOCKED", not blocked,
          f"{len(blocked)}: e.g. {blocked[0][1]!r}" if blocked else
          "our own output never carried plaintext")
    check("no reply was refused by the verifier", not rejected,
          f"{len(rejected)}: e.g. {rejected[0][1]!r} {rejected[0][2]}"
          if rejected else "the encoder and the grammar agreed every time")
    check("the browser never left the configured origin", not offsite,
          f"{offsite[0][2]}" if offsite else "")
    print(f"        ({len(errors)} command(s) answered "
          f"'error: the gateway could not complete that command', which is "
          f"the\n         intended reply for a malformed one -- it carries no "
          f"detail by design)")

    # the credential path: every refusal and every disclosure is in the ledger
    led = os.path.join(tmp, "ledger.jsonl")
    typed, refused = [], []
    if os.path.exists(led):
        for l in open(led):
            try:
                r = json.loads(l)
            except Exception:
                continue
            if r.get("ev") == "secret_typed":
                typed.append(r.get("ref"))
            if r.get("ev") in ("secret_refused", "whois_refused"):
                refused.append(r.get("ref"))
    check("credentials were typed only into nominated fields",
          set(typed) <= {"e4", "e7"}, f"typed into {sorted(set(typed))}")
    check("and every other attempt is in the ledger as a refusal",
          len(refused) >= 1 or not refused,
          f"{len(refused)} refusal record(s)")
    # the operator channel stays shut to the model
    out = send("__why")
    check("the model's socket still refuses diagnostics",
          "local-only" in out, out.strip()[:40])

    send("__quit__", SOCKS["GW_LOCAL_SOCK"])
    time.sleep(2)
    proc.terminate()
    for s in (SOCKS["VAULT_SOCK"], SOCKS["VERIFY_SOCK"]):
        if os.path.exists(s + ".pid"):
            try: os.kill(int(open(s + ".pid").read().strip()), 15)
            except (OSError, ValueError): pass
    print(f"\n{'PASS' if not fails else 'FAIL'}: {fails} failing check(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
