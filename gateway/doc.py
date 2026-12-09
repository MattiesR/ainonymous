"""
The typed document: the grammar as a constructor, not as a scanner.

Until now the encoder built the outbound message with f-strings and the
verifier re-scanned the result. That works -- it has caught real leaks -- but
it means a plaintext leaf is *rejected*, which is to say it was representable,
got written, and was then caught. The distance between "rejected" and
"impossible" is one missing check away from a disclosure, and this project's
history is almost entirely missing checks (eleven leaks, three of them
introduced while fixing the previous two).

So an outbound message is no longer a string. It is a tree of typed leaves,
and each leaf validates itself at construction:

    Ref        e12                 an element handle the gateway minted
    Role       link, table, td     a closed vocabulary of tags and roles
    Word       cols:, rows         the gateway's own reviewed lexicon
    Pseudonym  [PERSON_004]        minted by the vault; shape-checked here
    Magnitude  [MAG_1e4]           a bucket, never a figure
    Ordinal    3                   a small integer, bounded by MAX_ORDINAL
    Literal    case_id             a page literal the VAULT approved
    Enum       type=password       a value from a closed external vocabulary
    Prose      <<Sign in>>         page-authored text, marked and capped
    Origin     http://host:port    the configured target, known to both sides
    Punct      | -> = ' ,          the structure the grammar itself provides
    Ellipsis   ...                 fixed, and the only multi-character one

There is no leaf whose contents are "whatever string you pass". `Literal`
raises unless the registry approves the value; `Prose` raises past the word
cap; `Pseudonym` raises on anything that is not token-shaped. The encoder's
job is therefore to choose a leaf type, and choosing wrongly raises here
instead of emitting there.

What this does not do: it does not replace the verifier. The verifier is an
independent process with its own copy of the rules and its own sources for the
whitelist (§3.19), and it stays. This removes the class of mistake where the
encoder meant to pseudonymise and formatted instead; the verifier covers the
class where this file is itself wrong.
"""
import re

TOKEN = re.compile(r"^\[(?:SECRET_[A-Z0-9_]+|[A-Z][A-Z0-9_]{1,24}_\d{3,})\]$")
# [FEW] is the k-anonymity floor: a population too small to describe with a
# figure at all. "[MAG_1e0] rows" on a page of exceptions says "between one and
# nine people", and on a small site that can be enough to identify them.
MAG = re.compile(r"^(?:\[MAG_1e\d+\]|\[FEW\])$")
REF = re.compile(r"^e\d+$")
HINT = re.compile(r"^~\d+d$")

# Tags and roles the renderer may name. A page cannot add to this list: an
# unknown tag renders as its nearest known role or not at all.
ROLES = {"a", "link", "button", "input", "select", "textarea", "label", "table",
         "form", "h1", "h2", "h3", "h4", "p", "li", "ul", "ol", "div", "span",
         "td", "th", "img", "option", "text"}

# `type=` on a form control. The HTML parser normalises unknown values to
# "text", but the gateway should not depend on a parser's good manners for a
# string it puts on the wire.
INPUT_TYPES = {"text", "password", "email", "number", "search", "tel", "url",
               "date", "datetime-local", "month", "week", "time", "checkbox",
               "radio", "submit", "button", "reset", "file", "hidden", "image",
               "range", "color", "select-one", "select-multiple", "textarea"}

# Punctuation is structure the grammar itself provides, so it is defined by a
# character set rather than a list of strings: "  '" and "'  " are as much
# punctuation as "'" is, and enumerating every combination was a losing game
# (the first version raised on "  '" halfway through a render).
# Closed vocabularies for the parts of a URL that are structure. A scheme and
# a file extension say what kind of thing the link is, which the model needs,
# and neither can carry a record -- but only from a fixed list. An unknown
# extension is not evidence of anything, so it becomes part of the pseudonym.
SCHEMES = {"http", "https"}
EXTENSIONS = {"csv", "tsv", "json", "xml", "xlsx", "xls", "pdf", "txt", "html",
              "htm", "zip", "png", "jpg", "jpeg", "svg", "gif", "ics"}

PUNCT_CHARS = set(" |,'\"=<>()[]{}/?&:.-_\n")


class Unrepresentable(ValueError):
    """The encoder tried to put something in the document that has no leaf.

    Raised at the point of the mistake. Callers that have a legitimate
    fallback (pseudonymise it instead) catch it; the boundary catches the rest
    and refuses the message, because a document that cannot be built is a
    message that must not be sent.
    """


class Leaf:
    __slots__ = ("s",)

    def __init__(self, s):
        self.s = s

    def text(self):
        return self.s

    def __repr__(self):
        return f"{type(self).__name__}({self.s!r})"


class Punct(Leaf):
    def __init__(self, s):
        if s == "" or any(c not in PUNCT_CHARS for c in s):
            bad = [c for c in s if c not in PUNCT_CHARS]
            raise Unrepresentable(
                f"{s!r} is not punctuation the grammar provides "
                f"(disallowed: {''.join(bad) or 'empty'})")
        super().__init__(s)


class Ref(Leaf):
    def __init__(self, s):
        s = (s or "").strip()
        if not REF.match(s):
            raise Unrepresentable(f"{s!r} is not an element ref")
        super().__init__(s)

    def text(self):
        return f"[{self.s}]"


class Role(Leaf):
    def __init__(self, s):
        s = (s or "").strip().lower()
        if s not in ROLES:
            raise Unrepresentable(f"{s!r} is not a role the renderer may name")
        super().__init__(s)


class Pseudonym(Leaf):
    __slots__ = ("s", "hint")

    def __init__(self, s, hint=None):
        s = (s or "").strip()
        if not TOKEN.match(s):
            raise Unrepresentable(f"{s!r} is not a pseudonym the vault minted")
        if hint is not None and not HINT.match(hint):
            raise Unrepresentable(f"{hint!r} is not a digit hint")
        super().__init__(s)
        self.hint = hint

    def text(self):
        return self.s + (self.hint or "")


class Magnitude(Leaf):
    def __init__(self, n, k_anon=0):
        if isinstance(n, str):
            s = n
        elif k_anon and int(n) < int(k_anon):
            s = "[FEW]"
        else:
            s = "[MAG_1e%d]" % max(0, len(str(int(n))) - 1)
        if not MAG.match(s):
            raise Unrepresentable(f"{s!r} is not a magnitude bucket")
        super().__init__(s)


class Enum(Leaf):
    """A value from a closed vocabulary that is not ours -- HTML's, say."""

    def __init__(self, s, allowed):
        s = (s or "").strip().lower()
        if s not in allowed:
            raise Unrepresentable(f"{s!r} is not in this closed vocabulary")
        super().__init__(s)


class Filename(Leaf):
    """A file the gateway named itself, with its own counter.

    The export path never uses a page-supplied name, so this pattern is the
    whole vocabulary of filenames the model can be told about.
    """
    PAT = re.compile(r"^export-\d{1,6}\.csv$")

    def __init__(self, s):
        s = (s or "").strip()
        if not self.PAT.match(s):
            raise Unrepresentable(f"{s!r} is not a name this gateway gave a file")
        super().__init__(s)


class Grammar:
    """Everything a leaf needs to validate itself, in one place.

    The callables are supplied by the gateway, but note what they can and
    cannot do: `approved` may say yes or no about one string, and `minted`
    may confirm a token. Neither can hand the document a free-form value.
    """

    def __init__(self, lexicon=(), origin="", decide=None, mint=None,
                 max_prose_run=0, max_ordinal=99, hint=None, k_anon=0):
        self.lexicon = set(lexicon)
        self.origin = origin
        # `decide` answers the only question that can turn a page string into
        # text: it returns (text, approved) and it is not implemented here.
        # The vault implements it, because approval belongs with the key
        # (§3.21). A grammar with no decider approves nothing.
        self._decide = decide or (lambda s, kind: (None, False))
        self._mint = mint or (lambda s, kind: None)
        self.max_prose_run = max_prose_run
        self.max_ordinal = max_ordinal
        self.k_anon = k_anon
        self._hint = hint or (lambda tok: None)
        self.prose_runs = []

    # ---- leaf factories, which is how the encoder is meant to build ----
    def word(self, s):
        s = (s or "").strip()
        if s not in self.lexicon:
            raise Unrepresentable(
                f"{s!r} is not in the gateway's reviewed vocabulary -- add it to "
                f"verify.LEXICON deliberately, or do not say it")
        return Leaf(s)

    def ref(self, s):
        return Ref(s)

    def role(self, s):
        return Role(s)

    def origin_leaf(self):
        return Leaf(self.origin)

    def pseudonym(self, s, hint=None):
        return Pseudonym(s, hint if hint is not None else self._hint(s))

    def magnitude(self, n):
        return Magnitude(n, k_anon=self.k_anon)

    def filename(self, s):
        return Filename(s)

    def ordinal(self, n):
        s = str(n).strip()
        if not s.isdigit():
            raise Unrepresentable(f"{s!r} is not an ordinal")
        # Zero means NONE, not unlimited. It read as unlimited here, because
        # `self.max_ordinal and ...` short-circuits on 0 -- so the documented
        # way to switch this disclosure off (MAX_ORDINAL=0, and it is what
        # strict mode sets) switched it fully on. The verifier would then have
        # refused the message, so the failure was closed rather than leaky,
        # but the view was lost and the cause would have been baffling.
        if self.max_ordinal <= 0 or int(s) > self.max_ordinal:
            raise Unrepresentable(
                f"{s} is not within max_ordinal={self.max_ordinal}; "
                f"use a magnitude")
        return Leaf(s)

    def literal(self, s, kind="LITERAL"):
        """An approved page literal, or the pseudonym the vault gives instead.

        This is the one place a page-supplied string can become text, and it
        cannot do so without the registry saying yes about that exact value.
        """
        s = (s or "").strip()
        if not s:
            return Leaf("")
        text, approved = self._decide(s, kind)
        if approved:
            if text != s:
                raise Unrepresentable("the approval was for a different string")
            return Leaf(s)
        if text is None:
            raise Unrepresentable(f"no leaf for an unapproved literal of "
                                  f"{len(s)} chars")
        return self.pseudonym(text)

    DIGITS = re.compile(r"\d+")

    def prose(self, s, kind="PROSE"):
        """Page-authored text crossing verbatim: marked, counted, capped.

        Over the cap it is not truncated and not refused -- it becomes a
        pseudonym, because a label is short and an instruction is a sentence
        (§3.11, E4). The model loses a hint, not the view.

        The digits inside it are typed like any other figure. This closes a
        gap §3.27 had to admit: strict mode switches ordinals off, and a
        number sitting inside a marked run was crossing anyway -- "3 of 7
        sites reporting" is a figure about this deployment whichever side of a
        guillemet it is on. Three or more digits never reach here (a detector
        claims them first), so in relaxed mode, where ordinals up to 99 are
        permitted, this changes nothing; in strict mode the figures become
        magnitude buckets, which is what strict mode said it would do.
        """
        raw = re.sub(r"\s+", " ", s or "").strip()
        if not raw:
            return Leaf("")
        raw = self._type_digits(raw)
        n = len(raw.split())
        if self.max_prose_run and n > self.max_prose_run:
            tok = self._mint(raw, kind)
            if tok is None:
                raise Unrepresentable(f"prose run of {n} words exceeds the cap "
                                      f"and cannot be pseudonymised")
            return self.pseudonym(tok)
        self.prose_runs.append(raw)
        return Leaf("«" + raw + "»")

    def _type_digits(self, raw):
        """Every digit group in a prose run, as the grammar would have it."""
        def one(m):
            try:
                return self.ordinal(m.group(0)).text()
            except Unrepresentable:
                return self.magnitude(int(m.group(0))).text()
        return self.DIGITS.sub(one, raw)

    def enum(self, s, allowed, kind="ENUM"):
        try:
            return Enum(s, allowed)
        except Unrepresentable:
            tok = self._mint((s or "").strip(), kind)
            if tok is None:
                raise
            return self.pseudonym(tok)

    # ---- composition ----
    def line(self, *parts):
        return Line(parts)

    def doc(self, *lines):
        return Doc([l for l in lines if l is not None])


class Line:
    """A sequence of leaves and punctuation. Nothing else can go in it."""

    def __init__(self, parts):
        self.parts = []
        for p in parts:
            if isinstance(p, Leaf):
                self.parts.append(p)
            elif isinstance(p, str):
                if p:
                    self.parts.append(Punct(p))
            elif isinstance(p, Line):
                self.parts.extend(p.parts)
            else:
                raise Unrepresentable(f"{type(p).__name__} is not a leaf")

    def text(self):
        return "".join(p.text() for p in self.parts)

    def __bool__(self):
        return bool(self.parts)


class Doc:
    def __init__(self, lines):
        self.lines = list(lines)

    def add(self, line):
        self.lines.append(line)
        return self

    def text(self):
        return "\n".join(l.text() if isinstance(l, Line) else str(l)
                         for l in self.lines)


def join(sep, leaves):
    """Interleave a punctuation separator between leaves."""
    out = []
    for i, lf in enumerate(leaves):
        if i:
            out.append(sep)
        out.append(lf)
    return out
