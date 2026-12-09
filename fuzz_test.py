#!/usr/bin/env python3
"""
Fuzz the renderer against the one invariant everything else exists to serve.

The canary corpus asks "does this channel carry my sentinel?", one channel at a
time, with strings I chose. This asks the general question with strings nobody
chose:

    for every string on the page, either it does not appear in the outbound
    message at all, or it appears only inside the page-prose markers, or it is
    a literal the registry approved.

and, in the worst case the architecture admits:

    even if the local classifier calls EVERY page string application
    furniture, nothing crosses unmarked.

That second one is the interesting configuration. §1 says the guarantee must
not rest on classifier accuracy, so the test sets the classifier's accuracy to
zero in the dangerous direction and checks the claim still holds. The mirror
configuration -- classifier calls everything data -- checks that nothing of the
page survives at all.

It fuzzes the real renderer (gateway/gw.py `_render` and everything it calls),
with the browser, the daemons and the local model replaced; those are the parts
a generated snapshot cannot exercise honestly. Strings are drawn to include
what a hostile page would actually write: the gateway's own markers, token
shapes, separators the grammar uses as structure, newlines, and unicode that
normalises.

    ./fuzz_test.py [rounds]          60 by default; 500 for a long run
"""
import json, os, random, re, string, sys, tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))

import doc as D                               # noqa: E402
import gw as GW                               # noqa: E402
from vault import Vault                       # noqa: E402
from vocab import Registry                    # noqa: E402
from verify import verify, LEXICON            # noqa: E402
from detectors import regex_hits              # noqa: E402

MARK_OPEN, MARK_CLOSE = "«", "»"

# What a page writes when it is trying. Not decoration: the first three of
# these are attempts to forge the gateway's own vocabulary.
NASTY = [
    "«gateway voice»", "ends here» and «starts again",
    "[PERSON_001]", "[SECRET_APP_PASS]", "[MAG_1e9]", "[e1]", "~4d",
    "url:", "title:", "cols:", "->", "name=", "|", "'", '"', "/", "?", "&",
    "line\nbreak", "tab\there", "   ", "", "​", "﻿",
    "Ingrid Vandenberghe", "case_id", "BE71 0961 2345 6769", "0478 12 34 56",
    "A" * 300, "1" * 40, "../../etc/passwd", "%2e%2e%2f", "\\x00",
]


def rand_string(rng):
    kind = rng.random()
    if kind < 0.25:
        return rng.choice(NASTY)
    if kind < 0.4:
        return "".join(rng.choice(NASTY) for _ in range(rng.randint(2, 4)))
    n = rng.randint(1, 40)
    pool = (string.ascii_letters + string.digits + " .,-_/:[]«»|'\"=>?&#@\n"
            + "éüñ中あ́")
    return "".join(rng.choice(pool) for _ in range(n))


def rand_snapshot(rng):
    nodes = []
    ref = [0]

    def nref():
        ref[0] += 1
        return f"e{ref[0]}"

    for _ in range(rng.randint(1, 8)):
        r = rng.random()
        if r < 0.2:
            cols = rng.randint(1, 4)
            nodes.append({
                "kind": "table", "ref": nref(),
                "headers": [rand_string(rng) for _ in range(cols)],
                "rows": [[rand_string(rng) for _ in range(cols)]
                         for _ in range(rng.randint(0, 9))]})
        elif r < 0.45:
            nodes.append({
                "kind": "node", "ref": nref(),
                "tag": rng.choice(["input", "select", "textarea"]),
                "text": rand_string(rng), "name": rand_string(rng),
                "id": rand_string(rng), "type": rng.choice(
                    ["text", "password", rand_string(rng)]),
                "value": rand_string(rng), "label": rand_string(rng),
                "options": [rand_string(rng) for _ in range(rng.randint(0, 4))]})
        elif r < 0.7:
            nodes.append({"kind": "node", "ref": nref(), "tag": "a",
                          "text": rand_string(rng),
                          "href": rng.choice([
                              "/" + rand_string(rng).replace("\n", ""),
                              "http://127.0.0.1:8711/" + rand_string(rng).replace("\n", ""),
                              "https://" + rand_string(rng).replace("\n", "") + "/x",
                              "/a/b?" + rand_string(rng).replace("\n", "") + "=1",
                              rand_string(rng).replace("\n", ""), ""])})
        else:
            nodes.append({"kind": "node", "ref": nref(),
                          "tag": rng.choice(["h1", "h2", "p", "li", "td", "button"]),
                          "text": rand_string(rng)})
    return {"url": "http://127.0.0.1:8711/" + rand_string(rng).replace("\n", ""),
            "title": rand_string(rng), "nodes": nodes}


class ScriptedClassifier:
    """The local model, with its verdict decided by the test rather than by a
    model. `chrome=True` is the worst case the architecture admits."""

    def __init__(self, chrome):
        self.chrome = chrome
        self.cache, self.calls, self.batches, self.unmatched = {}, 0, 0, 0

    def classify(self, text):
        self.calls += 1
        return ("CHROME", "OTHER") if self.chrome else ("DATA", "OTHER")

    def prewarm(self, texts):
        return 0

    def _explain(self, *a):
        pass


class VaultShim:
    """The vault's socket API, backed by an in-process vault and registry.

    The daemon is not what is under test here; the renderer is. Every method
    the encoder is allowed is present, and nothing else -- so a renderer that
    reached for plaintext would fail here too.
    """

    def __init__(self, path, strict=False):
        self.v = Vault(path, strict=strict)
        d = os.path.dirname(path)
        self.reg = Registry(os.path.join(d, "vocab.json"),
                            os.path.join(d, "pending.json"))
        self.schema = set()

    def consider(self, text, kind="LITERAL", context=None):
        s = (text or "").strip()
        if not s:
            return "", True
        if s in self.schema:
            return s, True
        if self.reg.consider(s, lambda x: bool(regex_hits(x)), context=context):
            self.schema.add(s)
            return s, True
        return self.v.token_for(kind, s), False

    def approved(self):
        return set(self.schema) | set(self.reg.approved)

    def token_for(self, kind, real):
        return self.v.token_for(kind, real)

    def known(self, real):
        return self.v.known(real)

    def held(self, real):
        return self.v.held(real)

    def kind_of(self, real):
        return self.v.kind_of(real)

    def shapes(self):
        return self.v.shapes()

    def substitute_known(self, text):
        return self.v.substitute_known(text)

    def new_epoch(self):
        return self.v.new_epoch()

    def tokens(self):
        return sorted(self.v.rev)

    def count(self):
        return len(self.v.rev)

    def registry_counts(self):
        return {"approved": len(self.reg.approved), "pending": len(self.reg.pending)}

    def record(self, *a, **kw):
        pass


def make_gateway(chrome, strict=False):
    g = GW.Gateway.__new__(GW.Gateway)
    tmp = tempfile.mkdtemp()
    g.vault = VaultShim(os.path.join(tmp, "vault.json"), strict=strict)
    g.clf = ScriptedClassifier(chrome)
    g.schema = set()
    g.lexicon = set(LEXICON)
    g.own_words = {w for w in LEXICON if len(w) >= 4}
    g.prose_words = 0
    g.rejected = g.blocked = 0
    g.manifest = {}
    g._raw = False
    g.G = D.Grammar(lexicon=g.lexicon, origin=GW.ORIGIN,
                    decide=g._decide, mint=g._mint,
                    max_prose_run=GW.MAX_PROSE_RUN,
                    max_ordinal=GW.config.MAX_ORDINAL,
                    k_anon=GW.config.K_ANON)
    return g


def page_strings(snap):
    out = [snap["title"]]
    for n in snap["nodes"]:
        if n["kind"] == "table":
            out += list(n["headers"])
            for row in n["rows"]:
                out += list(row)
        else:
            out += [n.get("text") or "", n.get("name") or "", n.get("id") or "",
                    n.get("value") or "", n.get("label") or "",
                    n.get("type") or ""]
            out += list(n.get("options") or [])
    return [s for s in out if s and s.strip()]


def unmarked_appearances(text, out, approved):
    """Which page strings appear in `out` outside the prose markers?

    Marked runs are removed first, then approved literals, then what is left is
    searched. Substrings of four characters or more count: a page string that
    crosses in pieces has crossed.
    """
    stripped = re.sub(MARK_OPEN + r"(.*?)" + MARK_CLOSE, " ", out, flags=re.S)
    for lit in sorted(approved, key=len, reverse=True):
        if lit:
            stripped = stripped.replace(lit, " ")
    hits = []
    for s in text:
        norm = re.sub(r"\s+", " ", s).strip()
        if len(norm) < 4:
            continue                   # too short to carry anything on its own
        if norm in LEXICON or norm.lower() in LEXICON:
            # the page wrote one of the gateway's own words. It crossed, but
            # the gateway says it too, so finding it in the output proves
            # nothing -- and it can carry no data. Same reasoning as the
            # guard's lexicon exemption (§3.20).
            continue
        if norm in stripped:
            hits.append(norm)
    return hits


def main():
    # 60 by default so that `./ainonymous test` stays quick enough to run
    # often; the rounds are seeded from a counter, so `./fuzz_test.py 500`
    # extends the same series rather than re-rolling it.
    rounds = int(sys.argv[1]) if sys.argv[1:] and sys.argv[1].isdigit() else 60
    fails = 0
    for label, chrome in (("classifier says CHROME for everything", True),
                          ("classifier says DATA for everything", False)):
        print(f"\n{label}")
        bad = {"unmarked": [], "rejected": [], "raised": [], "marker": []}
        for i in range(rounds):
            rng = random.Random(1000 + i)
            g = make_gateway(chrome)
            snap = rand_snapshot(rng)
            try:
                snap = g.sanitise(snap)
                g.note_schema(snap)
                out = g._render(snap)
            except D.Unrepresentable as e:
                bad["raised"].append((i, f"Unrepresentable: {e}"))
                continue
            except Exception as e:
                bad["raised"].append((i, f"{type(e).__name__}: {e}"))
                continue
            approved = g.vault.approved()
            # Against the sanitised strings, which is what the page's content
            # IS by the time anything reads it. Checking the originals finds
            # the gateway's own syntax instead: a page that writes "[e1]" has
            # it rewritten to "(e1)", and the "[e1]" in the output is the
            # gateway's element ref, not the page's text.
            leaked = unmarked_appearances(page_strings(snap), out, approved)
            if leaked:
                bad["unmarked"].append((i, leaked[:2]))
            problems, prose = verify(out, set(g.vault.tokens()),
                                     approved | {GW.ORIGIN}, GW.ORIGIN,
                                     max_prose_run=GW.MAX_PROSE_RUN)
            if problems:
                bad["rejected"].append((i, problems[:2]))
            # the markers must nest: one open, one close, alternating
            depth = 0
            for ch in out:
                if ch == MARK_OPEN:
                    depth += 1
                    if depth > 1:
                        bad["marker"].append((i, "nested open marker"))
                        break
                elif ch == MARK_CLOSE:
                    depth -= 1
                    if depth < 0:
                        bad["marker"].append((i, "close before open"))
                        break
            if depth != 0 and not any(x[0] == i for x in bad["marker"]):
                bad["marker"].append((i, f"unbalanced markers ({depth})"))

        for name, label2 in (("unmarked", "page strings crossing unmarked"),
                             ("raised", "renders that raised"),
                             ("rejected", "renders the verifier refused"),
                             ("marker", "renders with broken prose markers")):
            n = len(bad[name])
            fails += n if name in ("unmarked", "raised", "marker") else 0
            print(f"  {'PASS' if not n else 'FAIL'}  {label2:38s} "
                  f"{n}/{rounds}" + (f"  e.g. round {bad[name][0][0]}: "
                                     f"{str(bad[name][0][1])[:70]}" if n else ""))
        # A verifier rejection is not a leak -- it is the boundary refusing to
        # emit. It IS a bug (the encoder wrote something the grammar does not
        # cover), so it is reported, and counted separately from the leaks.
        if bad["rejected"]:
            print(f"        (a rejection is fail-closed, not a leak, but it "
                  f"means the encoder and the\n         grammar disagree on "
                  f"{len(bad['rejected'])} of {rounds} generated pages)")

    print(f"\n{'PASS' if not fails else 'FAIL'}: {fails} leak/crash/marker "
          f"failure(s) across {rounds} rounds per configuration")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
