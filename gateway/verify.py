"""
Independent verifier -- the second opinion on every outbound message.

The scrubber decides what is sensitive. This decides what is *sayable*, and it
does so without consulting the scrubber's reasoning: it re-scans the finished
text and rejects it unless every word is one of

  * a pseudonym the vault minted,          [PERSON_004]  [SECRET_APP_PASS]
  * a magnitude bucket or digit hint,       [MAG_1e4]     ~4d
  * an element reference,                   [e17]
  * a literal the registry approved,        case_id
  * the configured target origin,           http://127.0.0.1:8711
  * a word from LEXICON below -- the fixed vocabulary the gateway is allowed
    to use when speaking about itself.

Anything else is unknown provenance and the message is refused.

Two properties make this worth having. It is a whitelist, so a leak has to be
*representable* before it can happen, rather than merely undetected; and it is
a separate implementation from the encoder, which matters because every leak
found in this project so far was our own bug, three of them introduced while
fixing the previous two. If the encoder starts emitting prose nobody reviewed,
this refuses it until a human adds the word.
"""
import os, re

# The gateway's own voice. Every word the gateway may say about itself, its
# state, or the shape of a page. Adding to this list is a review step on
# purpose: it is the only way new text can reach the model.
LEXICON = {
    # frames and labels
    "url:", "title:", "cols:", "options=", "name=", "id=", "type=", "value=",
    "label=", "href=", "page", "of", "more", "rows", "(hidden)", "...",
    # the same keys again without their separator, since words are split on '='
    "name", "id", "type", "value", "label", "options", "href", "cols", "url",
    "title",
    # roles
    "a", "link", "button", "input", "select", "textarea", "label", "table",
    "form", "h1", "h2", "h3", "h4", "p", "li", "ul", "ol", "div", "span",
    "td", "th", "img", "option", "text", "checkbox", "password", "submit",
    "select-one", "radio", "email", "number", "search", "tel", "url", "date",
    # command acknowledgements
    "clicked", "filled", "with", "refused:", "opened", "saved", "locally:",
    "size:", "columns", "data", "rows:", "bytes",
    "(file", "contents", "were", "not", "read", "into", "this", "transcript)",
    # status
    "vault", "entries:", "local-LLM", "classifications:", "cached,", "session",
    "in", "passes", "verdicts", "that", "could", "be", "matched", "back",
    "(forced", "to", "DATA):", "egress", "blocks:", "local", "files",
    "(contents", "never", "leave", "machine):", "out/", "out", "no", "downloadable",
    "at", "unknown", "command:", "navigation", "is", "pinned", "the",
    "configured", "target", "origin", "download", "failed:",
    # a URL scheme is structure, not content
    "http:", "https:",
    "cached", "verifier", "rejections:", "prose", "words", "last", "view:",
    "contents", "shape", "columns:", "entries", "available",
    # refusal vocabulary
    "!!", "EGRESS", "BLOCKED", "--", "gateway", "refused", "emit", "view.",
    "plaintext", "present", "for", "unredacted", "chars)", "(", ")",
    "permitted", "on", "origin", "may", "only", "typed", "nominated",
    "field(s);", "it", "element", "one",
    # the vault refuses in its own voice now, and those refusals are egress
    # too: moving the check to the point where bytes leave immediately found
    # that refusal messages had never been verified at all
    "credential", "holds", "bound", "named", "fields,", "and", "has", "check",
    # the page's own network, reported in the audit line
    "page", "requests", "hosts", "hosts,", "refused,", "other",
    # what the model is told when a command fails: no traceback, no paths
    "error:", "could", "complete", "that",
    # what the site asked automated clients not to do (gateway/robots.py).
    # No apostrophes anywhere in the gateway's voice: this tokenizer splits on
    # `'` because page text is full of quotes, so "the site's policy" would be
    # two words neither of which can be reviewed.
    "site", "policy", "asked", "automated", "clients", "fetch", "path",
    "own",
    "its", "own,", "inside", "other", "command", "local-only", "answering",
}

TOKEN = re.compile(r"^\[(?:SECRET_[A-Z0-9_]+|[A-Z][A-Z0-9_]{1,24}_\d{3,})\]$")
MAG = re.compile(r"^(?:\[MAG_1e\d+\]|\[FEW\])$")
REF = re.compile(r"^\[?e\d+\]?$")   # bracketed in views, bare in command acks
HINT = re.compile(r"^~\d+d$")
# A file the gateway itself named. The export path writes out/export-NN.csv
# with its own counter precisely so that no page-supplied name reaches the
# wire -- but the name still has to be sayable, and it was not: the `files`
# listing was refused the first time out/ had a file in it.
FILENAME = re.compile(r"^export-\d{1,6}\.csv$")

# Small integers are structure in practice: page numbers, "1 of 3", a step
# counter. Navigation depends on them, and the detector layer only catches
# three digits or more, so they had been crossing by accident rather than by
# decision. They are a leaf of the grammar now, with a bound, so the
# disclosure is explicit and tunable: anything larger must be a magnitude
# bucket. On a small population a count can still identify -- a deployment
# that cares sets MAX_ORDINAL=0 and reads [MAG_1e0] instead.
# The closed vocabularies the grammar may emit, from the grammar itself
# rather than copied here. A real page carried `type=hidden` -- which
# doc.INPUT_TYPES permits and this lexicon had never heard of -- and the
# verifier refused the whole view. Two files holding the same list is how
# that happens; one file holding it is how it stops (§3.38).
try:
    from doc import INPUT_TYPES, SCHEMES, EXTENSIONS
    CLOSED = set(INPUT_TYPES) | set(SCHEMES) | set(EXTENSIONS)
except ImportError:
    CLOSED = set()

try:
    from config import MAX_ORDINAL          # one default, shared (§3.21)
except ImportError:                          # importable on its own for tests
    MAX_ORDINAL = int(os.environ.get("MAX_ORDINAL", "99"))
ORDINAL = re.compile(r"^\d{1,9}$")
# words are split on whitespace and on the separators the encoder uses as
# structure. Bracketed tokens are kept whole.
SPLIT = re.compile(r"[\s|,/?&=>'\"]+|->")

# Page-authored text that crossed verbatim is wrapped in guillemets by the
# encoder. The verifier does not have to guess provenance: anything inside the
# marks is page prose, to be counted and capped; anything outside must be
# a pseudonym, a verified literal, or the gateway's own vocabulary.
PROSE = re.compile(r"\u00ab(.*?)\u00bb", re.S)


def words(text):
    """Every word in the message, with its line number, structure removed."""
    out = []
    for i, line in enumerate(text.splitlines()):
        for raw in SPLIT.split(line):
            raw = raw.strip()
            if raw:
                out.append((i, raw))
    return out


def _strip(w):
    """Remove the decorations the encoder hangs off a pseudonym: a magnitude
    hint ([NUMBER_001]~4d) or a file extension ([PERSON_010].csv)."""
    bare = re.sub(r"~\d+d$", "", w)
    if not bare:
        return w                      # the hint was the whole word
    m = re.match(r"^(\[[A-Z][A-Z0-9_]*_\d{3,}\])\.[A-Za-z0-9]{1,5}$", bare)
    return m.group(1) if m else bare


def verify(text, vault_tokens, approved, origin, extra_ok=(),
           max_prose_words=0, max_prose_run=0):
    """Check an outbound message.

    Returns (problems, prose) where `problems` are words of unknown
    provenance -- a hard refusal -- and `prose` is the page-authored text that
    crossed verbatim inside guillemets, which is an accounted-for disclosure
    rather than an unknown one. Caps of 0 mean unlimited.
    """
    prose = [m.group(1).strip() for m in PROSE.finditer(text)]
    if max_prose_run:
        for run in prose:
            n = len(run.split())
            if n > max_prose_run:
                problems_run = (0, f"prose run of {n} words exceeds "
                                   f"max_prose_run={max_prose_run}")
                return [problems_run], prose
    if max_prose_words:
        total = sum(len(r.split()) for r in prose)
        if total > max_prose_words:
            return [(0, f"{total} prose words exceeds "
                        f"max_prose_words={max_prose_words}")], prose
    text = PROSE.sub(" ", text)          # accounted for; not re-checked below
    return _unknown(text, vault_tokens, approved, origin, extra_ok), prose


def _unknown(text, vault_tokens, approved, origin, extra_ok=()):
    ok_literals = set(approved) | set(extra_ok)
    scheme_host = {origin, origin.rstrip("/"), origin.split("://")[-1],
                   origin.split("://")[0] + ":"}
    problems = []
    for line, w in words(text):
        if w in LEXICON or w.lower() in LEXICON:
            continue
        if w.lower() in CLOSED:
            continue
        if REF.match(w) or MAG.match(w) or HINT.match(w) or FILENAME.match(w):
            continue
        # MAX_ORDINAL=0 means no ordinals at all, not unlimited. This line
        # happened to be right because `and MAX_ORDINAL` is falsy at 0; the
        # grammar's copy of the same test was not (§3.27), so it is spelled
        # out here rather than left to luck.
        if ORDINAL.match(w) and MAX_ORDINAL > 0 and int(w) <= MAX_ORDINAL:
            continue
        w = _strip(w)                 # [NUMBER_001]~4d, [PERSON_010].csv
        if w in LEXICON or REF.match(w) or MAG.match(w) or HINT.match(w):
            continue
        if TOKEN.match(w):
            if w in vault_tokens:
                continue
            problems.append((line, f"{w} (pseudonym not in the vault)"))
            continue
        if w in scheme_host or w in ok_literals:
            continue
        # a URL built from an approved origin plus pseudonymised parts
        if w.startswith(origin):
            tail = w[len(origin):]
            if all(not p or TOKEN.match(p) or MAG.match(p) or p in ok_literals
                   or p in LEXICON for p in tail.split("/")):
                continue
        if w.endswith(":") and w[:-1] in ok_literals:
            continue
        problems.append((line, w))
    return problems
