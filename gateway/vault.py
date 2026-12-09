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
    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self.fwd = {}   # (kind, real) -> token
        self.rev = {}   # token -> real
        self.counts = {}
        if os.path.exists(path):
            d = json.load(open(path))
            self.rev = d["rev"]
            self.fwd = {tuple(k.split("\x00", 1)): v for k, v in d["fwd"].items()}
            self.counts = d["counts"]

    def save(self):
        with open(self.path, "w") as f:
            json.dump({"rev": self.rev,
                       "fwd": {"\x00".join(k): v for k, v in self.fwd.items()},
                       "counts": self.counts}, f, indent=1)

    def token_for(self, kind, real):
        """Deterministic, stable pseudonym for a real value within this session."""
        real = real.strip()
        key = (kind, real)
        with self._lock:
            if key in self.fwd:
                return self.fwd[key]
            n = self.counts.get(kind, 0) + 1
            self.counts[kind] = n
            tok = f"[{kind}_{n:03d}]"
            self.fwd[key] = tok
            self.rev[tok] = real
            self.save()
            return tok

    def real_for(self, token):
        return self.rev.get(token)

    def rehydrate(self, s):
        """Replace every [KIND_nnn] in s with its real value. Used on the way IN."""
        return TOKEN_RE.sub(lambda m: self.rev.get(m.group(0), m.group(0)), s)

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
        for (kind, r), tok in self.fwd.items():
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
        self.known("")                      # refresh the index
        candidates = [r for r in sorted(self._known, key=len, reverse=True)
                      if len(r) >= 4]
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
                new_part, n = re.subn(pat, self._known[real].replace("\\", "\\\\"), part)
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
        for (kind, real), tok in self.fwd.items():
            if kind == "SECRET":
                continue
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
        for (kind, real), tok in self.fwd.items():
            r = (real or "").strip()
            if kind == "SECRET" or not lo <= len(r) <= hi:
                continue
            sig = "".join("9" if c.isdigit() else "A" if c.isalpha() else c for c in r)
            idx.setdefault(sig, (kind, tok))
        return idx

    def secrets(self):
        """All plaintext the remote side must never see."""
        return [v for v in self.rev.values() if len(v.strip()) >= 4]
