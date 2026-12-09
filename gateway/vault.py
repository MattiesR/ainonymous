"""
Token vault: the only place where pseudonym <-> real value lives.

Stays on this machine, in a session-scoped file. The remote model only ever
receives the left-hand side (e.g. PERSON_004); the gateway rehydrates the
right-hand side locally when it has to type a value into the page.
"""
import json, os, re, threading

TOKEN_RE = re.compile(r"\[(?:SECRET_[A-Z0-9_]+|[A-Z][A-Z0-9_]{1,24}_\d{3,})\]")

DISTINCT = set("-_/:#@.")

def shape(s):
    """Collapsed character-class shape, or None if the string is not
    identifier-shaped enough for the shape to be evidence.

      'BE-ANT' -> 'A-A'      'NL-NB'    -> 'A-A'      (same cohort)
      'ACC-40001' -> 'A-9'   'Dashboard' -> None       (plain word)
      'Sign in' -> None      (whitespace: ordinary prose)
    """
    s = (s or "").strip()
    if not 3 <= len(s) <= 24 or any(c.isspace() for c in s):
        return None
    out, prev = [], None
    for c in s:
        cls = "9" if c.isdigit() else "A" if c.isalpha() else c
        if cls != prev:
            out.append(cls)
        prev = cls
    sh = "".join(out)
    # a shape is only evidence if it carries structure a word would not
    if not any(c.isdigit() or c in DISTINCT for c in sh):
        return None
    return sh


class Vault:
    """The pseudonym map, optionally re-randomised per snapshot.

    In relaxed mode a value keeps one pseudonym for the session, and the
    forward key is (kind, real). In strict mode the key is (kind, real, epoch)
    and the gateway opens a new epoch for every snapshot, so the same person
    is a different pseudonym on every page. The reverse map keeps every epoch,
    which is what lets `open /r/[IDENT_014]` still work three views later --
    re-randomising the way out must not break the way back in.

    What that costs is linkage, and linkage is what the model uses to work:
    "this is the same account I saw on the summary page" stops being
    available. What it buys is that equality, frequency and co-occurrence --
    facts about the data that cross without any string crossing -- stop
    crossing too. §3.27 has the measurement.
    """

    def __init__(self, path, strict=False, per_occurrence=False):
        self.path = path
        self.strict = strict
        self.per_occurrence = per_occurrence
        self.epoch = 0
        self._lock = threading.Lock()
        self.fwd = {}   # (kind, real[, epoch]) -> token
        self.rev = {}   # token -> real
        self.counts = {}
        if os.path.exists(path):
            d = json.load(open(path))
            self.rev = d["rev"]
            self.fwd = {tuple(k.split("\x00")) for k in ()} or {
                tuple(k.split("\x00")): v for k, v in d["fwd"].items()}
            self.counts = d["counts"]
            self.epoch = d.get("epoch", 0)

    # How many mints may go unwritten. The whole map is rewritten on each
    # save, so writing on every mint is quadratic in the number of strings on
    # a page: a profile of one real listing page spent 197 of 226 seconds in
    # json.dump, from 1,511 saves (§3.37). The bound on the risk is what
    # makes this safe: nothing the model can act on is emitted before
    # flush(), because the egress guard asks the vault a question first and
    # every such question flushes.
    SAVE_EVERY = int(os.environ.get("VAULT_SAVE_EVERY", "128"))

    def save(self, force=False):
        """Mark the map dirty, and write it when it is worth writing."""
        self._unsaved = getattr(self, "_unsaved", 0) + 1
        if not force and self._unsaved < self.SAVE_EVERY:
            return
        self.flush()

    def flush(self):
        if not getattr(self, "_unsaved", 0):
            return
        self._unsaved = 0
        self._write()

    def _write(self):
        with open(self.path, "w") as f:
            json.dump({"rev": self.rev,
                       "fwd": {"\x00".join(str(x) for x in k): v
                               for k, v in self.fwd.items()},
                       "counts": self.counts, "epoch": self.epoch}, f, indent=1)

    def new_epoch(self):
        """Start a new snapshot. Only meaningful in strict mode."""
        with self._lock:
            self.epoch += 1
            return self.epoch

    def _key(self, kind, real):
        if self.per_occurrence:
            # a fresh key every time, so nothing is ever reused
            self.counts["__occ"] = self.counts.get("__occ", 0) + 1
            return (kind, real, self.epoch, self.counts["__occ"])
        if self.strict:
            return (kind, real, self.epoch)
        return (kind, real)

    def token_for(self, kind, real):
        """A pseudonym for this value: stable for the session in relaxed mode,
        stable for one snapshot in strict mode."""
        real = real.strip()
        with self._lock:
            key = self._key(kind, real)
            if key in self.fwd:
                return self.fwd[key]
            n = self.counts.get(kind, 0) + 1
            self.counts[kind] = n
            tok = f"[{kind}_{n:03d}]"
            self.fwd[key] = tok
            self.rev[tok] = real
            self._index(kind, real, tok)
            self.save()
            return tok

    def _index(self, kind, real, tok):
        """Keep the derived indexes current instead of rebuilding them.

        Every index here used to be invalidated by `len(self.rev)` changing,
        which means a page that mints n pseudonyms rebuilds each index n times:
        quadratic in the strings on the page, and a real page has thousands
        (§3.37). Updating them on insert is the same information at O(1).
        """
        if hasattr(self, "_known"):
            self._known[real] = tok
            self._known_n = len(self.rev)
        if hasattr(self, "_held"):
            self._held.add(real)
            self._held_n = len(self.rev)
            self._candidates = None
        if hasattr(self, "_shape_cache") and kind != "SECRET":
            sh = shape(real)
            if sh:
                self._shape_cache.setdefault(sh, (kind, tok))
            self._shape_n = len(self.rev)

    def real_for(self, token):
        return self.rev.get(token)

    def rehydrate(self, s):
        """Replace every [KIND_nnn] in s with its real value. Used on the way IN."""
        return TOKEN_RE.sub(lambda m: self.rev.get(m.group(0), m.group(0)), s)

    def held(self, real):
        """Has this value been judged data at any point, in any epoch?

        The sticky rule is about the VERDICT, not the token: a value the vault
        has ever held is data for the rest of the session, even in strict mode
        where its pseudonym changes on every page. Separating the two was the
        whole difficulty of strict mode -- re-randomising the token must not
        re-open a question that was already settled.
        """
        if getattr(self, "_held_n", -1) != len(self.rev):
            self._held = {r.strip() for r in self.rev.values()}
            self._held_n = len(self.rev)
            self._candidates = None
        real = (real or "").strip()
        return bool(real) and real in self._held

    def known(self, real):
        """The token this exact value already has, if any.

        Verdicts must be sticky. The classifier can answer differently for the
        same string on a different day -- a cleared cache, a re-judged page --
        and if the vault already holds the value as data, the later CHROME
        verdict is simply wrong. Checking here makes the first data verdict
        final, and removes a whole class of inconsistency the egress guard
        would otherwise have to catch after the fact.
        """
        real = (real or "").strip()
        if not real:
            return None
        if self.strict or self.per_occurrence:
            # the verdict is sticky, the pseudonym is not: if this value has
            # ever been held, give it this snapshot's token (minting one if
            # this snapshot has not needed it yet)
            if not self.held(real):
                return None
            kind = self.kind_of(real) or "OTHER"
            return self.token_for(kind, real)
        if getattr(self, "_known_n", -1) != len(self.rev):
            self._known = {r.strip(): t for t, r in self.rev.items()}
            self._known_n = len(self.rev)
        return self._known.get(real)

    def kind_of(self, real):
        """The kind already assigned to this exact value, if any.

        Lets a caller ask "what is this slot's other members' kind?" without
        being handed the vault's plaintext to iterate over -- the reason this
        exists is that the cohort rule used to walk fwd.items() from the
        encoder, which is the one process that should never hold plaintext.
        """
        real = (real or "").strip()
        for key, tok in self.fwd.items():
            kind, r = key[0], key[1]
            if r.strip() == real and kind != "SECRET":
                return kind
        return None

    def substitute_known(self, text):
        """Replace any value the vault already holds, wherever it appears
        inside text. A string can be judged chrome as a whole while still
        containing something judged data on its own -- 'Escalations (no
        reports)' carries '(no reports)' -- and the longer verdict must not
        smuggle the shorter value across.

        Two hard-won constraints:

        * It must never substitute inside an existing pseudonym. A short value
          such as "OTHER" (a real option in one site's format list) otherwise
          rewrites the kind of every token into [[OTHER_035]_101], corrupting
          them and making the guard see plaintext everywhere.
        * Matches must respect word boundaries, so a held value cannot be
          rewritten inside a longer unrelated word.
        """
        self.held("")                       # refresh the index
        # the candidate list is sorted longest-first so a longer held value
        # wins over a shorter one it contains. Sorting it per call is one more
        # per-string cost that a page with thousands of strings cannot afford.
        if getattr(self, "_candidates", None) is None:
            self._candidates = [r for r in sorted(self._held, key=len,
                                                  reverse=True)
                                if len(r) >= 4]
        candidates = self._candidates
        if not candidates:
            return (text, False)

        hit = False
        out = []
        # split on existing tokens and leave those spans untouched
        for part in re.split(r"(" + TOKEN_RE.pattern + r")", text):
            if not part:
                continue
            if TOKEN_RE.fullmatch(part):
                out.append(part)
                continue
            for real in candidates:
                if real not in part:
                    continue
                pat = re.escape(real)
                if real[0].isalnum(): pat = r"\b" + pat
                if real[-1].isalnum(): pat = pat + r"\b"
                tok = self.known(real)
                if not tok:
                    continue
                new_part, n = re.subn(pat, tok.replace("\\", "\\\\"), part)
                if n:
                    part, hit = new_part, True
            out.append(part)
        return ("".join(out), hit)

    def shapes(self):
        """{collapsed shape -> (kind, token)} for every identifier-shaped value
        the vault holds. Lets a later string be judged by the company it keeps."""
        if getattr(self, "_shape_n", -1) == len(self.rev):
            return self._shape_cache
        idx = {}
        for key, tok in self.fwd.items():
            kind, real = key[0], key[1]
            if kind == "SECRET":
                continue
            if (self.strict or self.per_occurrence) and (
                    len(key) < 3 or key[2] != self.epoch):
                continue          # only this snapshot's tokens may be shown
            sh = shape(real)
            if sh:
                idx.setdefault(sh, (kind, tok))
        self._shape_cache, self._shape_n = idx, len(self.rev)
        return idx

    def signatures(self, lo=3, hi=24):
        """{coarse signature -> (kind, token)} for the values held.

        The 'did something cross verbatim that looks like a value we hold?'
        audit needs this, and used to build it by iterating the plaintext map
        in the encoder. Computed here, it answers the same question with
        nothing but shapes and token names leaving the vault.
        """
        idx = {}
        for key, tok in self.fwd.items():
            kind, real = key[0], key[1]
            r = (real or "").strip()
            if kind == "SECRET" or not lo <= len(r) <= hi:
                continue
            sig = "".join("9" if c.isdigit() else "A" if c.isalpha() else c for c in r)
            idx.setdefault(sig, (kind, tok))
        return idx

    def secrets(self):
        """All plaintext the remote side must never see."""
        return [v for v in self.rev.values() if len(v.strip()) >= 4]
