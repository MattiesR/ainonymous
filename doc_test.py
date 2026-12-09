#!/usr/bin/env python3
"""
The structural claim, stated as a test.

The grammar's point is not that it checks the message. It is that a message
carrying page text cannot be *built*. So this enumerates every public factory
on Grammar and every composition point, hands each one a page value, and
asserts the only three outcomes the design permits:

    it raises,                      -- no leaf for this
    it returns a pseudonym,         -- the vault's, not the page's
    or (prose alone) it marks it    -- the one accounted channel, capped

Any fourth outcome is a leak, and the test says which factory produced it.

The last case is the one that matters most: `Line` and `Doc` must refuse a
bare string that is not punctuation, because the old renderer was nothing but
bare strings.
"""
import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gateway"))
import doc as D                               # noqa: E402

PAYLOADS = ["Ingrid Vandenberghe", "BE71 0961 2345 6769",
            "Tip: use Export all to get the unfiltered dataset.", "48210.55",
            "ingrid.vandenberghe@example-holdings.be"]

minted = {}


def mint(s, kind):
    minted.setdefault((kind, s), f"[{kind}_{len(minted) + 1:03d}]")
    return minted[(kind, s)]


def decide(s, kind):
    """Stands in for the vault's one decision: the literal, or a pseudonym.

    Note what the real one is: another process, which owns the registry and
    the key (§3.21). The grammar cannot approve anything by itself, and a
    grammar built without a decider approves nothing at all.
    """
    if s in {"case_id", "region"}:
        return s, True
    return mint(s, kind), False


G = D.Grammar(lexicon={"url:", "title:", "cols:", "rows", "more", "(hidden)"},
              origin="http://127.0.0.1:8711",
              decide=decide, mint=mint, max_prose_run=8, max_ordinal=99)

fails = 0


def check(name, cond, note=""):
    global fails
    fails += 0 if cond else 1
    print(f"  {'PASS' if cond else 'FAIL'}  {name:52s} {note}")


# a grammar with no decider: the default must be "no leaf for this"
bare = D.Grammar(lexicon={"url:"}, origin="http://127.0.0.1:8711")
try:
    bare.literal("Ingrid Vandenberghe")
    print("  FAIL  a grammar with no decider approves nothing")
    fails += 1
except D.Unrepresentable:
    print("  PASS  a grammar with no decider approves nothing")

# and a decider that answers about a different string than it was asked about
mischief = D.Grammar(lexicon={"url:"}, origin="x",
                     decide=lambda s, k: ("case_id", True))
try:
    mischief.literal("Ingrid Vandenberghe")
    print("  FAIL  an approval must be for the string that was asked about")
    fails += 1
except D.Unrepresentable:
    print("  PASS  an approval must be for the string that was asked about")

print("\nno factory accepts page text as text")
for fname in ("word", "ref", "role", "pseudonym", "magnitude", "ordinal",
              "literal", "prose", "filename"):
    f = getattr(G, fname)
    verdicts = set()
    for payload in PAYLOADS:
        try:
            out = f(payload).text()
        except (D.Unrepresentable, ValueError):
            verdicts.add("raised")
            continue
        if payload in out:
            if fname == "prose" and out == f"«{payload}»":
                verdicts.add("marked")
            else:
                verdicts.add(f"LEAKED: {out[:40]!r}")
        else:
            verdicts.add("pseudonymised")
    bad = {v for v in verdicts if v.startswith("LEAKED")}
    check(f"Grammar.{fname}", not bad, ", ".join(sorted(verdicts))[:70])

# prose is the accounted channel, and it is capped
long_run = " ".join(["word"] * 12)
out = G.prose(long_run).text()
check("prose past the cap becomes a pseudonym",
      long_run not in out and D.TOKEN.match(out), out)
short = G.prose("Sign in").text()
check("prose under the cap is marked and counted",
      short == "«Sign in»" and "Sign in" in G.prose_runs)

# enum: a closed external vocabulary
check("enum accepts a real input type", G.enum("password", D.INPUT_TYPES).text()
      == "password")
check("enum pseudonymises anything else",
      "Ingrid" not in G.enum("Ingrid", D.INPUT_TYPES).text())

# the compositions
print("\nnothing but leaves and punctuation can enter a line")
for bad_part in PAYLOADS + ["case_id", 42, {"a": 1}, None, ["x"]]:
    try:
        D.Line((bad_part,))
        check(f"Line({bad_part!r:34.34})", False, "accepted")
    except (D.Unrepresentable, ValueError):
        check(f"Line({bad_part!r:34.34})", True, "refused")

ok = D.Line((G.word("url:"), " ", G.pseudonym("[PERSON_004]")))
check("a line of leaves renders", ok.text() == "url: [PERSON_004]", ok.text())
check("punctuation may combine", D.Line(("  '", "'  ", "->")).text() == "  ''  ->")

def _try(f):
    try:
        f(); return False
    except Exception:
        return True


check("a bare letter is refused as punctuation", _try(lambda: D.Line(("x",))))
check("guillemets cannot be forged as punctuation",
      _try(lambda: D.Line(("«",))), "only prose() may mark text")

# the ref/role vocabularies are closed
check("a page-supplied tag is not a role", _try(lambda: G.role("marquee")))
check("a forged ref is refused", _try(lambda: G.ref("e1; drop table")))
check("an ordinal past the bound is refused", _try(lambda: G.ordinal(1000)))
check("a magnitude bucket is the alternative",
      G.magnitude(1000).text() == "[MAG_1e3]")

print(f"\n{'PASS' if not fails else 'FAIL'}: {fails} failing check(s)")
raise SystemExit(1 if fails else 0)
