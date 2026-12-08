# ainonymous — implementation plan

**Goal.** Let a strong remote model (Claude) drive a browser application holding
confidential data, such that no sensitive data reaches the model provider.

**Status.** Proof of concept works and is in this repository. This document
reports what the experiments established, what they broke, and how the
production system must differ.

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
minted, a literal the registry approved, the configured origin, or one of 154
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
  is separately blocked by the credential policy;
- the verifier rejects the *whole message* on anything unknown, including
  gateway prose nobody reviewed — adding a word to `LEXICON` is a review step on
  purpose, and it caught our own new status line the first time it ran.

**Remaining in P1.** The typed document itself: the encoder still builds text
and the verifier re-scans it, which works but means the grammar is enforced by a
scanner rather than by construction. Replacing the renderer with typed leaves
(`Ref`, `Role`, `Pseudonym`, `Literal`, `Magnitude`) would make a plaintext leaf
unrepresentable instead of merely rejected. Also outstanding: running the
verifier as a *separate process* rather than an in-process module, so a crash or
a bypass in the encoder cannot skip it.

### P2 — Isolation and secrets
Network namespace for the gateway; no network for the broker; egress proxy that
logs every request; vault in its own process and uid, exposing only
"type credential into field"; hash-chained audit log.
**Exit:** `curl` from the broker's namespace fails; the vault process never
returns a value over its socket (property-tested); audit chain verifies.

### P3 — Classification quality and deployment packs
Detector library with per-deployment packs; slot-cohort classification as the
default unit; registry curation workflow with a review queue; measure
over-redaction and task success.
**Exit:** on a labelled corpus, zero data-as-literal decisions; over-redaction
below an agreed threshold; harvest benchmark still 48/48.

### P4 — Utility and modes
Strict mode (per-snapshot pseudonym re-randomisation, no equality side channel,
k-anonymity floor on counts) vs relaxed mode. Vocabulary UX. Warm-cache
provisioning so first-visit latency is paid once per deployment, not per session.
**Exit:** measured utility cost of strict mode on the benchmark; documented
guidance on which mode fits which data class.

### P5 — Productionisation
Packaging, supervision, health checks, metrics, log rotation, incident runbook,
upgrade path for detector/registry packs, and a documented re-identification
procedure for the operator.
**Exit:** a second person can deploy it against their own application from the
README without reading the source.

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

---

## 7. What we measure

### 7.1 Channel inventory (every one needs a canary test)
Text nodes · element attributes (`value`, `placeholder`, `title`, `alt`,
`aria-label`) · table headers · option lists · URL host/path/query/fragment ·
download filenames · byte and row counts · page titles · diagnostic and error
messages · status counters · vault size · timing · console and network logs
(excluded) · screenshots (excluded).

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
