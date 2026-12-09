"""
Local scrubber. Two stages, both entirely on this machine:

  stage 1  deterministic detectors (regex)   -- cheap, never misses what it covers
  stage 2  local LLM classifier (Ollama)     -- judges every remaining text node
                                                UI_CHROME vs DATA

Policy is deny-by-default: a text node reaches the remote model verbatim only
if stage 1 found no pattern in it AND the local LLM calls it application
chrome. Everything else becomes a stable pseudonym from the vault.
"""
import collections, concurrent.futures as cf, json, re, os, hashlib, hmac
import urllib.request

# Which controls actually fired. Checking outputs cannot see a control that
# stopped running: `self._raw = scrub is not self.scrub` was always True, so
# the prewarm pass and the slot-cohort rules were skipped for days with every
# test green. The gateway resets this per render and reports it, and CI asserts
# the expected controls ran.
STATS = collections.Counter()
from vault import shape
try:
    from config import CLASSIFY
except ImportError:                       # importable on its own for tests
    CLASSIFY = os.environ.get("CLASSIFY", "sync")

OLLAMA = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
MODEL  = os.environ.get("SCRUB_MODEL", "qwen3:8b")

# ---------- stage 1: deterministic detectors ----------
# in gateway/detectors.py, because the vault process needs them without the
# classifier that follows
from detectors import DETECTORS, regex_hits   # noqa: E402,F401

# ---------- stage 2: local LLM classifier ----------
SYS = """You are a privacy filter running on a private machine. You classify ONE short
string taken from a web page's accessibility tree. Decide whether the string is
generic application chrome, or whether it carries data about this deployment or
its records.

CHROME = navigation labels, button text, column headers, field labels, generic
instructions, pagination, product-neutral words. Nothing specific to a record,
a person, an organisation, a place, a date or an amount.

DATA = anything naming or describing a person, an organisation, a customer, a
place, a free-text remark, an identifier, a quantity, a status about a specific
record, or the deployment's own name.

Answer with JSON only: {"class":"CHROME"} or {"class":"DATA","kind":"PERSON|ORG|PLACE|FREETEXT|IDENT|OTHER"}.
When unsure, answer DATA."""

WORKERS = int(os.environ.get("SCRUB_WORKERS", "1"))
KINDS = {"PERSON", "ORG", "PLACE", "FREETEXT", "IDENT", "OTHER"}


class LocalClassifier:
    def __init__(self, cache_path, model=MODEL):
        self.model = model
        self.cache_path = cache_path
        self.key = self._cache_key()
        self.cache = json.load(open(cache_path)) if os.path.exists(cache_path) else {}
        self.calls = 0          # strings judged by the model
        self.batches = 0        # round trips to the model
        self.unmatched = 0      # verdicts that came back unusable -> forced to DATA

    def _save(self):
        json.dump(self.cache, open(self.cache_path, "w"))

    def prewarm(self, texts):
        """Judge the page's new strings concurrently instead of one after another.

        Does nothing when CLASSIFY=off: there is nothing to warm.

        Three measured dead ends, kept here so nobody repeats them:

          one JSON response holding 16 verdicts   2m15s   (was 77s)
          the same calls 4 and 6 at a time        no change at all
          qwen2.5:3b instead of qwen3:8b          2.5x slower, cold in VRAM

        Generated tokens dominate, and this Ollama serialises requests per
        model, so neither batching nor threads buy anything; the small model
        loses to the big one simply for not being resident. What is left is
        judging FEWER strings, which is what this does: it flattens the page
        to the exact set the classifier would be asked about (see candidates),
        drops duplicates, drops anything already cached, and judges the rest
        once. Each verdict stays welded to its own string -- there is no index
        to misalign, so no batch can smear one string's verdict onto another.

        WORKERS stays at 1 because concurrency measured flat here; raise it if
        your Ollama is configured with OLLAMA_NUM_PARALLEL above 1.
        """
        if CLASSIFY == "off":
            return 0
        todo, seen = [], set()
        flat = []
        for t in texts:
            flat += candidates(t)
        for t in flat:
            if t in seen:
                continue
            seen.add(t)
            if self._key(t) not in self.cache:
                todo.append(t)
        if not todo:
            return 0
        STATS["prewarm_passes"] += 1
        STATS["prewarm_strings"] += len(todo)
        self.batches += 1
        with cf.ThreadPoolExecutor(WORKERS) as ex:
            list(ex.map(self.classify, todo))
        return len(todo)

    def _cache_key(self):
        """A per-deployment key for the cache's digests.

        The cache used to be keyed by a bare sha256 of model+string. It holds
        no plaintext, which is why it looked harmless -- but an unsalted digest
        of a short string is an oracle: anyone with the file and a list of
        likely names can confirm which of them this site showed. The ledger
        learned this already (§3.17 uses an HMAC for exactly this reason); this
        file predates that reasoning. A key makes the digests meaningless to a
        reader who does not have it, and it is why a provisioning pack ships
        reviewable plaintext of the CHROME strings instead of this file.
        """
        path = self.cache_path + ".key"
        if os.path.exists(path):
            return bytes.fromhex(open(path).read().strip())
        import secrets
        k = secrets.token_bytes(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(k.hex())
        return k

    def _key(self, text):
        """Cache key includes the model: a verdict is only valid for the model
        that gave it. Keyed by string alone, swapping or re-quantising the
        local model would silently inherit every stale verdict -- including the
        wrong ones that the cohort rules were added to cover for."""
        return hmac.new(self.key, f"{self.model}\x00{text}".encode(),
                        hashlib.sha256).hexdigest()[:16]

    def classify(self, text):
        key = self._key(text)
        if key in self.cache:
            return tuple(self.cache[key])
        body = json.dumps({
            "model": self.model,
            "messages": [{"role": "system", "content": SYS},
                         {"role": "user", "content": f"String: {text!r}\n/no_think"}],
            "stream": False, "think": False,
            "options": {"temperature": 0, "num_predict": 40},
            "format": {"type": "object",
                       "properties": {"class": {"type": "string", "enum": ["CHROME", "DATA"]},
                                      "kind": {"type": "string"}},
                       "required": ["class"]},
        }).encode()
        req = urllib.request.Request(f"{OLLAMA}/api/chat", body,
                                     {"Content-Type": "application/json"})
        try:
            raw = json.load(urllib.request.urlopen(req, timeout=120))["message"]["content"]
            d = json.loads(raw)
            cls = "CHROME" if d.get("class") == "CHROME" else "DATA"
            kind = (d.get("kind") or "OTHER").upper()
        except Exception as e:                      # fail closed
            cls, kind = "DATA", "OTHER"
        kind = kind if kind in {"PERSON","ORG","PLACE","FREETEXT","IDENT","OTHER"} else "OTHER"
        self.calls += 1
        STATS["llm_calls"] += 1
        self.cache[key] = [cls, kind]
        self._save()
        return cls, kind

    def _explain(self, text, cls, kind, by):
        """Operator-only audit trail. Holds plaintext: never leaves the machine."""
        with open(os.path.join(os.path.dirname(self.cache_path), "decisions.jsonl"), "a") as f:
            f.write(json.dumps({"text": text, "class": cls, "kind": kind, "by": by}) + "\n")


def candidates(text):
    """Exactly the strings scrub_text would put to the classifier.

    A string with a detector hit is split around it, and the leftovers are what
    the model is asked about -- so prewarming the whole string is not enough.
    Missing these was the reason the first parallel pass still crawled: sixty
    sentence fragments were each costing a round trip of their own.
    """
    text = re.sub(r"\s+", " ", text or "").strip()
    if not text:
        return []
    hits = regex_hits(text)
    if not hits:
        return [text]
    out, pos = [], 0
    for s, e, _k, _v in hits:
        out += candidates(text[pos:s])
        pos = e
    out += candidates(text[pos:])
    return out


# A deterministic override on the classifier's CHROME verdict, for strings
# shaped like a proper noun. OFF by default, and the reason is a measurement
# rather than a preference. On the labelled corpus (quality_test.py --full):
#
#                        leaks            over-redaction
#   without              0 det / 1 clf    2/82  = 2%
#   with NAME_OVERRIDE=1 0 det / 1 clf    6/82  = 7%
#
# It caught nothing the classifier had missed -- on this corpus qwen already
# calls every name DATA -- and the four new casualties were "Export CSV",
# "Download CSV", "Field Service" and "Monthly Close", which is to say the
# words a person needs in order to use the page (§3.9: a control that gets in
# the way gets switched off). Kept behind the flag because a weaker local
# model might need it, and because the measurement is worth more written down
# than re-derived.
NAME_OVERRIDE = os.environ.get("NAME_OVERRIDE", "0") == "1"
NAME_SHAPE = re.compile(r"^(?:[A-Z][\w'’-]+)(?:\s+(?:van|von|de|der|den|"
                        r"du|di|da|la|le|el|bin|ibn|of)?\s*[A-Z][\w'’-]+)+$")


def looks_like_a_name(text, approved=()):
    """Two or more capitalised words, none of them reviewed vocabulary.

    The idea is deny-by-default taken one step further: a classifier that
    calls `Ingrid Vandenberghe` application furniture is wrong in the only
    direction that matters, and the shape of a personal or organisation name
    is one of the few things a regex can see. What it cannot see is the
    difference between that and `Monthly Close`.
    """
    t = (text or "").strip()
    if not 3 <= len(t) <= 60 or t in approved:
        return False
    return bool(NAME_SHAPE.match(t))


def scrub_text(text, vault, clf):
    """Return (redacted_text, n_replacements). Never returns source plaintext."""
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return "", 0
    hits = regex_hits(text)
    if hits:
        STATS["detector_hits"] += len(hits)
        # pattern found: tokenise the matches, then judge what is left over
        out, pos, n = [], 0, 0
        for s, e, kind, val in hits:
            lead = text[pos:s]
            if lead.strip():
                sub, k = scrub_text(lead, vault, clf)
                out.append(sub); n += k
            else:
                out.append(lead)
            tok = vault.token_for(kind, val)
            if kind in ("NUMBER", "MONEY"):      # keep magnitude, hide the value
                tok += "~%dd" % len(re.sub(r"\D", "", val))
            out.append(tok); n += 1
            clf._explain(val, "DATA", kind, "regex")
            pos = e
        tail = text[pos:]
        if tail.strip():
            sub, k = scrub_text(tail, vault, clf)
            out.append(sub); n += k
        else:
            out.append(tail)
        return "".join(out), n
    held = vault.known(text)
    if held:                      # already judged data once: that is final
        STATS["vault_sticky"] += 1
        return held, 1
    if CLASSIFY == "off":
        # Not asked, so not chrome. The detectors, the registry and the packs
        # have already had their say; what is left is data by default, which
        # is the policy this system has always claimed and the classifier was
        # only ever softening (§3.37).
        STATS["unasked"] += 1
        clf._explain(text, "DATA", "OTHER", "unasked")
        return vault.token_for("OTHER", text), 1
    cls, kind = clf.classify(text)
    if cls == "CHROME":
        swapped, hit = vault.substitute_known(text)
        if hit:
            STATS["vault_substring"] += 1
            clf._explain(text, "DATA", "OTHER", "vault-substring")
            return swapped, 1
        # The classifier judges one string with no idea what its neighbours are.
        # If something the vault already holds wears the same identifier shape,
        # that is stronger evidence than a single verdict: BE-ANT and NL-NB are
        # the same kind of thing, whatever the model said about either alone.
        sib = vault.shapes().get(shape(text))
        if sib:
            STATS["shape_cohort"] += 1
            clf._explain(text, "DATA", sib[0], "shape-cohort")
            return vault.token_for(sib[0], text), 1
        if NAME_OVERRIDE and looks_like_a_name(text):
            STATS["name_override"] += 1
            clf._explain(text, "DATA", "PERSON", "name-shape")
            return vault.token_for("PERSON", text), 1
        clf._explain(text, cls, kind, "qwen")
        return text, 0
    clf._explain(text, cls, kind, "qwen")
    return vault.token_for(kind, text), 1


def scrub_cohort(values, vault, clf):
    """Scrub strings that share a structural slot -- a table column, a select's
    options -- as one unit. One data verdict condemns the whole slot, which is
    what a per-string classifier can never work out on its own.

    Returns (list of scrubbed values, n_tokenised).
    """
    vals = [re.sub(r"\s+", " ", v or "").strip() for v in values]
    first = [scrub_text(v, vault, clf) for v in vals]
    if not any(n for _, n in first):
        return [t for t, _ in first], 0        # nothing in the slot is data
    out, n = [], 0
    for v, (txt, k) in zip(vals, first):
        if k or not v:
            out.append(txt); n += k
            continue
        kind = _cohort_kind(vals, vault) or "OTHER"
        clf._explain(v, "DATA", kind, "slot-cohort")
        out.append(vault.token_for(kind, v)); n += 1
    return out, n


def _cohort_kind(vals, vault):
    """The kind already assigned to this slot's other members.

    Asked of the vault one value at a time on purpose: the earlier version
    iterated vault.fwd here, which meant the encoder held the whole plaintext
    map in order to answer a question about one column.
    """
    for v in vals:
        kind = vault.kind_of(v)
        if kind:
            return kind
    return None
