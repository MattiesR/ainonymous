"""
Which literals may cross the boundary verbatim.

The gateway lets a table's column headers through unpseudonymised, because a
model cannot read a table whose columns are [OTHER_12] | [OTHER_13]. But the
headers come from the page, and a page is untrusted input. E1 showed the
consequence: a <th> containing "Margot Lambrechts" -- a name appearing nowhere
else, so never in the vault, and matching no detector -- crossed verbatim while
the same value in a <td> was pseudonymised correctly.

An allowlist populated from untrusted input is not an allowlist. So a literal
crosses only if it is either:

  1. in the operator's reviewed registry (vocabulary.json), or
  2. shaped like a machine identifier, which records almost never are.

Everything else is pseudonymised with a kind that still says what it was, so
the model sees [HEADER_003] and knows it is a column label without learning
its text. Rejected candidates are written to schema-pending.json for the
operator to promote if they are genuinely schema.
"""
import json, os, re

# A page controls its own markup, so identifier shape is weak evidence: the
# canary corpus pushed "Calder-Winthrope" through a name= attribute and kebab
# case alone would have waved it past. Corroboration raises the cost: a real
# field name or column recurs across the application, while an exfiltration
# payload is written once. A literal is approved on shape only after it has
# been seen in this many distinct page contexts.
CORROBORATE = int(os.environ.get("VOCAB_CORROBORATE", "2"))

# Registry-only mode: shape never approves anything. The correct setting for a
# deployment whose records are names, where no shape test can be trusted.
STRICT = os.environ.get("VOCAB_STRICT", "") not in ("", "0", "false", "no")

# Machine-shaped identifiers only. A separator (case_id, total-eur, a.b) or a
# lowerCamel hump (amountEur) is evidence that a human did not write it as
# prose. A BARE word is not: 'Ingrid' is shaped exactly like 'Region', and
# 'MargotLambrechts' is shaped exactly like a class name. Bare words must come
# from SAFE_WORDS or the operator's registry, never from the page.
SEPARATED = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:[_.\-][A-Za-z0-9]+)+$")
LOWER_CAMEL = re.compile(r"^[a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)+$")

# a few single words that are unmistakably interface vocabulary
SAFE_WORDS = {
    "id", "name", "date", "time", "type", "status", "total", "amount", "count",
    "value", "format", "link", "preview", "updated", "created", "modified",
    "description", "notes", "note", "owner", "region", "subject", "title",
    "email", "phone", "address", "quantity", "price", "currency", "period",
    "start", "end", "due", "category", "label", "code", "reference", "source",
}

MAX_LEN = 40


def vocabulary_shape(s, detectors=None):
    """True when a literal is shaped like schema rather than like a record.

    Deliberately strict. 'case_id', 'amount_eur' and 'amountEur' pass on
    shape; 'amount' and 'region' pass because they are in SAFE_WORDS;
    'Ingrid', 'MargotLambrechts', 'Margot Lambrechts', 'Date of birth' and
    'ingrid@x.be' all fail. A header that fails is not refused -- it is
    pseudonymised as a HEADER, so the model still sees the column structure,
    and the operator can promote it through the registry after review.
    """
    s = (s or "").strip()
    if not s or len(s) > MAX_LEN:
        return False
    if any(c.isspace() for c in s):
        return False
    if s.lower() in SAFE_WORDS:
        return True
    if detectors and detectors(s):          # anything a detector matches is data
        return False
    return bool(SEPARATED.match(s) or LOWER_CAMEL.match(s))


class Registry:
    """The operator's reviewed vocabulary, plus a corroboration queue.

    Three ways a literal becomes crossable, in descending trust:

      0. the operator put it in vocabulary-rejected.json (never, ever),
      1. the operator put it in vocabulary.json (always honoured),
      2. it is in SAFE_WORDS (shipped, reviewed here, not page-derived),
      3. it is machine-shaped AND has been seen in CORROBORATE distinct page
         contexts (off in STRICT mode).

    Candidates waiting on (3) sit in schema-pending.json with the contexts that
    have sighted them, so the operator can see what is being proposed and why.
    """

    def __init__(self, approved_path, pending_path, strict=None,
                 corroborate=None, rejected_path=None):
        self.approved_path = approved_path
        self.pending_path = pending_path
        # The operator's refusals. A candidate the operator has looked at and
        # said no to must not come back next week because the site showed it
        # on a second page: a review that does not stick is a review that will
        # be done again and then skipped.
        self.rejected_path = rejected_path or (
            os.path.splitext(approved_path)[0] + "-rejected.json")
        self.strict = STRICT if strict is None else strict
        self.corroborate = CORROBORATE if corroborate is None else corroborate
        self.approved = set(self._load(approved_path, []))
        self.rejected = set(self._load(self.rejected_path, []))
        self._stamp = self._mtimes()
        raw = self._load(pending_path, {})
        # tolerate the older list-shaped file
        self.pending = {k: [] for k in raw} if isinstance(raw, list) else {
            k: list(v) for k, v in raw.items()}

    def _mtimes(self):
        return tuple(os.path.getmtime(f) if os.path.exists(f) else 0
                     for f in (self.approved_path, self.rejected_path))

    def refresh(self):
        """Re-read the operator's files if they changed under us.

        The operator approves and rejects by editing those files (review.py),
        which is the only way their authority can outrank the running
        processes: the vault holds the registry, and nothing on the
        model-facing side has an op that adds a word (§3.21). So the vault
        watches the files instead of offering an approval API, and a decision
        made during a session takes effect in that session.
        """
        stamp = self._mtimes()
        if stamp == self._stamp:
            return False
        self.approved = set(self._load(self.approved_path, []))
        self.rejected = set(self._load(self.rejected_path, []))
        self._stamp = stamp
        return True

    @staticmethod
    def _load(path, default):
        try:
            return json.load(open(path))
        except Exception:
            return default

    def flush(self):
        """Write the review queue if anything was added since the last one."""
        if getattr(self, "_pending_dirty", False):
            self._pending_dirty = False
            self._write(self.pending_path, self.pending)

    def _save(self, path, value):
        # The queue is rewritten whole, so writing it per candidate is
        # quadratic in the candidates on a page (§3.37). Approvals still go
        # straight to disk -- they change what may cross -- while the queue,
        # which changes only what a human will be asked about, waits for the
        # flush the vault performs before anything is emitted.
        if path == self.pending_path:
            self._pending_dirty = True
            return
        self._write(path, value)

    def _write(self, path, value):
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(value, f, indent=1, sort_keys=True)
        os.replace(tmp, path)

    def allows(self, s):
        s = (s or "").strip()
        self.refresh()
        return s in self.approved and s not in self.rejected

    def consider(self, s, detectors=None, context=None):
        """May this page-supplied literal cross verbatim?"""
        s = (s or "").strip()
        if not s:
            return False
        self.refresh()
        if s in self.rejected:
            return False
        if s in self.approved:
            return True
        if s.lower() in SAFE_WORDS:
            self.approved.add(s)
            self._save(self.approved_path, sorted(self.approved))
            return True
        if self.strict or not vocabulary_shape(s, detectors):
            self._queue(s, context)
            return False
        seen = self._queue(s, context)
        if len(seen) >= self.corroborate:
            self.approved.add(s)
            self.pending.pop(s, None)
            self._save(self.approved_path, sorted(self.approved))
            self._save(self.pending_path, self.pending)
            return True
        return False

    def _queue(self, s, context):
        seen = self.pending.setdefault(s, [])
        ctx = context or "?"
        if ctx not in seen:
            seen.append(ctx)
            self._save(self.pending_path, self.pending)
        return seen
