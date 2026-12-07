#!/usr/bin/env python3
"""
Regression test for the cohort rules -- the fix for the NL-NB miss.

A single-string classifier cannot know that NL-NB is the same kind of thing as
BE-ANT. Two rules supply that context: a shape cohort (an identifier-shaped
string whose shape the vault already holds) and a slot cohort (a table column
or option list judged as one unit). This checks both fire, and that neither
touches ordinary interface text.
"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "gateway"))
from vault import Vault, shape
from scrubber import scrub_text, scrub_cohort

class FakeClf:
    """Stands in for qwen with a scripted verdict per string, so the test is
    about the cohort logic and not about the model's mood."""
    def __init__(self, data): self.data = data; self.cache = {}; self.calls = 0
    def classify(self, t): return ("DATA", self.data[t]) if t in self.data else ("CHROME", "OTHER")
    def _explain(self, *a): pass

def fresh(data):
    f = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
    f.close(); os.unlink(f.name)
    return Vault(f.name), FakeClf(data)

fails = 0
def check(name, got, want):
    global fails
    ok = got == want
    fails += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name:52s} {got}")

# 1. the original miss: qwen flags BE-ANT, calls NL-NB chrome
v, c = fresh({"BE-ANT": "PLACE"})
first, _ = scrub_text("BE-ANT", v, c)
second, _ = scrub_text("NL-NB", v, c)
check("sibling caught by shape cohort", second.startswith("[PLACE_"), True)
check("  and it is a different token than its sibling", first != second, True)

# 2. the same miss in the other order, inside one slot
v, c = fresh({"BE-ANT": "PLACE"})
out, n = scrub_cohort(["NL-NB", "BE-ANT", "DE-NRW"], v, c)
check("whole option list condemned by one verdict", all(o.startswith("[") for o in out), True)

# 3. a column where nothing is data stays readable
v, c = fresh({})
out, n = scrub_cohort(["open", "closed", "open"], v, c)
check("clean column left alone", (out, n), (["open", "closed", "open"], 0))

# 4. interface text must not be dragged in by a name of the same length
v, c = fresh({"Vermeulen": "PERSON"})
scrub_text("Vermeulen", v, c)
out, _ = scrub_text("Dashboard", v, c)
check("plain word not condemned by a same-length name", out, "Dashboard")

# 5. shapes: only identifier-shaped strings are evidence
for s, want in [("BE-ANT", "A-A"), ("NL-NB", "A-A"), ("ACC-40001", "A-9"),
                ("Dashboard", None), ("Sign in", None), ("Reports & exports", None)]:
    check(f"shape({s!r})", shape(s), want)

# 6. substitute_known must not touch the gateway's own pseudonyms, and must
#    respect word boundaries. A real site's format list contains "OTHER",
#    which otherwise rewrites the kind of every token into [[OTHER_035]_101].
v, c = fresh({})
v.token_for("OTHER", "OTHER")
name = v.token_for("PERSON", "Ingrid Vandenberghe")
check("existing pseudonym left intact", v.substitute_known("[e1] h2  [OTHER_008]")[0],
      "[e1] h2  [OTHER_008]")
check("held value inside prose substituted",
      v.substitute_known("naming Ingrid Vandenberghe here")[0],
      f"naming {name} here")
check("word boundary respected ('another')",
      v.substitute_known("the word another must survive")[0],
      "the word another must survive")
check("held value alone is substituted", v.substitute_known("OTHER alone")[0],
      "[OTHER_001] alone")

print(f"\n{'all cohort cases behaved as specified' if not fails else str(fails) + ' FAILED'}")
sys.exit(1 if fails else 0)
