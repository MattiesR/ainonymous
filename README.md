# ainonymous — a pseudonymising browser gateway

Drive a confidential browser-based application with a strong remote model
(Claude) while no page content, record or credential leaves the machine.

Start here: `./ainonymous posture` reports which of this file's claims the
kernel enforces on your machine and which hold only because the code is
correct. `docs/IMPLEMENTATION-PLAN.md` is the design and the thirty-four
findings behind it; `docs/RUNBOOK.md` is what to do when something is wrong.

A local LLM classifies every string on the page; sensitive strings are replaced
by stable pseudonyms before the view is handed to the remote model. The remote
model reasons over structure and pseudonyms, and acts by naming element refs and
tokens. The gateway rehydrates tokens locally and types the real values into the
real browser. The exported CSV is written to disk locally and is never read into
the conversation.

```
 ┌─────────────────────────────────────────┐  trust  ┌──────────────────┐
 │ this machine                            │ boundary│ remote model     │
 │                                         │         │                  │
 │  Chromium (CDP) ── allowlist proxy ──►  │         │  sees only:      │
 │    ↕ real DOM, real CSV   (one host)    │         │   [e12] input    │
 │  encoder            typed document      │  gwc    │   [PERSON_004]   │
 │    ↕ detectors + qwen3:8b ──────────────│────────►│   [MAG_1e4]      │
 │  vault  pseudonyms, credentials,        │  over a │   «page text»    │
 │         the registry, the audit ledger  │  unix   │                  │
 │    ↕                                    │  socket │  replies with:   │
 │  verifier  independent whitelist,       │◄────────│   click e12      │
 │            fails closed                 │         │   fill e8 [..]   │
 │  out/*.csv   logs/ledger.jsonl          │         │                  │
 └─────────────────────────────────────────┘         └──────────────────┘
      four processes, one socket each            the model's own process
      ./ainonymous posture says which of          runs in a namespace
      these boundaries the kernel enforces        with no network
```

Four processes rather than one, because each boundary is a thing some component
must not be able to do:

| | |
| --- | --- |
| **encoder** (`gateway/gw.py`) | drives the browser and builds the outbound message as a typed document. Holds no plaintext map, cannot approve a literal, cannot forge an audit record. |
| **vault** (`gateway/vaultd.py`) | the pseudonyms, the credentials (which it types itself), the approval registry, and the ledger it is the only writer of. |
| **verifier** (`gateway/verifyd.py`) | an independent whitelist with its own copy of the rules, sourcing what it allows from the vault rather than from the encoder. Unreachable means nothing is sent. |
| **egress proxy** (`gateway/egressd.py`) | the page's only route off the machine, carrying one host and recording every refusal. |

## Run it

```bash
./ainonymous start
```

Two windows, side by side:

| | |
| --- | --- |
| **LEFT** &nbsp; <http://127.0.0.1:8710/login> | the real application. Click it normally. |
| **RIGHT** <http://127.0.0.1:8714> | what the remote model sees. Watch only. |

Click anything on the left and the right window follows it: it fetches the page
you just landed on, runs every text node and value attribute through the local
classifier, and displays the result. No links, no forms, no scripts — the right
pane is a read-out, not a second browser.

The left port is a transparent pass-through to the app on 8711: same bytes,
same cookies, nothing rewritten. Because you browse *through* it, every
navigation is a request the process already sees, so nothing has to be injected
into the application to track where you are. That is what makes this work
against an app you do not control.

`./start.sh` clears the classifier cache by default, so the local model judges
every string from scratch as you explore — which is what driving an unfamiliar
app actually costs. Expect roughly:

| page | cold | warm |
| --- | --- | --- |
| login, reports | 10–15 s | instant |
| the 25-row revenue table | ~33 s (48 qwen calls, 354 regex hits) | 25 ms |

The right window shows a progress card with a live count while the model
reads. Pass `--warm` to keep the cache between runs.

### The gateway, driven as the model drives it

The two windows show the boundary; the gateway *is* the boundary. To drive it
yourself the way a remote model would — refs and tokens, no plaintext:

```bash
./gwc open /login
./gwc fill e4 '[SECRET_APP_USER]'
./gwc fill e7 '[SECRET_APP_PASS]'
./gwc click e8
./gwc click e2
./gwc export e13
```

`./gwc audit` reports the vault size, the classifier's work and the egress
block count. <http://127.0.0.1:8712> is a text split screen over the same
gateway, with a command bar and a footer that streams each verdict as qwen
makes it; its left pane is a screenshot of the real page, which is why it is
for the operator only and never shown to the model.

Or the whole thing scripted end to end, including the local leak audit:

```bash
./run_demo.sh
```

`./stop.sh` shuts everything down.

## Requirements

```bash
./setup.sh      # creates .venv, installs websocket-client, checks the rest
```

Ollama running locally with `qwen3:8b` (`ollama pull qwen3:8b`), and a Chromium
binary. `websocket-client` is the only Python dependency — everything else is
the standard library on purpose, to keep the trust boundary small. Override
`SCRUB_MODEL`, `CHROME_BIN`, `TARGET_ORIGIN` or `SCRUB_WORKERS` if your setup
differs.

## The blind harvest

The real test of the idea: can a model that has never seen the data explore an
unfamiliar portal and write working automation for it?

`app/bigapp.py` generates the portal from `os.urandom` on first boot and writes
the layout to `logs/site-truth.json`. That file is the control: the agent that
explored the site was not allowed to open it, so it knew the *conventions* the
generator can produce — six ways an export can be gated — and nothing about
which report sits where or how many there are. The site drawn for this run:

```
7 divisions, 22 sections, 46 reports, 7 gating preferences
```

Exploration went through `./gwc` only, on pseudonymised views. Two things made
it workable. Word-shaped path segments (`/d/clinical/escalations`) cross
verbatim, because they are the app's own vocabulary and navigation is
impossible without them. Record-identifying segments do not: `/r/1001` arrives
as `/r/[NUMBER_003]`, and `open /r/[NUMBER_003]` resolves locally, so the model
navigates by pseudonym without ever learning the id. **The egress guard forced
that distinction** — it refused a section page outright because the report ids
in its links were raw digits, which is how the hole was found.

From that, `harvest.py` was written: log in with vault tokens, tick every export
preference in one move rather than meeting each gate the hard way, breadth-first
crawl from `/home` and `/recent`, and for each report work through the gates
until an export link appears — last page of a pager, a two-step confirm, each
value of a required filter, a POST that builds the file on demand.

`verify_harvest.py` then opens the truth file for the first time:

```
CSV files downloaded      : 42
coverage                  : 42/42 (100%)
missed exports            : 0 PASS
files matching the source : 42/42 PASS      (columns and row counts verified)

per gate (downloaded / existing):
   direct 8/8   filter 9/9   gated 7/7   generate 6/6   paginate 5/5   wizard 7/7
```

Re-run against a second seed (7 divisions, 22 sections, **55** reports, 6
preferences) with `harvest.py` unchanged: **48/48**, again every gate type.
6,078 rows of real records landed in `out/harvest/`, in 34 seconds. The egress
transcript for the whole exercise was 6 kB, held 41 pseudonyms, and contained
no plaintext, no credential and no detector hit.

Two honest notes. The generator was written by the same agent that explored the
site, so the *space* of gates was known even though the instance was not — a
fair model of being told how an app works, not of meeting one cold. And the
harvester's own tally reports `direct=15` where the truth says `direct=8` plus
`gated=7`: having unlocked the preferences first, it could no longer tell the
two apart. It got the files; it just misattributed why they were easy.

## The five mechanisms that make it work

**1. Deny-by-default classification.** A string reaches the remote model
verbatim only if no deterministic detector fires on it *and* the local LLM calls
it application chrome (`gateway/scrubber.py`). The LLM is asked a single narrow
question per string and answers `{"class":"CHROME"}` or
`{"class":"DATA","kind":...}` under a JSON schema. Any error, timeout or
unparseable answer is treated as DATA — it fails closed. Classifications are
cached by string hash, so repeat visits cost nothing and are deterministic.

**2. Regex before the model.** Emails, IBANs, dates, phone numbers, account
IDs, money and long integers are caught by pattern, not by judgement. The local
LLM is only asked about what is left, which is where it is actually needed:
personal names, organisations, places and free text.

**3. Stable pseudonyms, not noise.** The vault maps each real value to one
pseudonym for the whole session, so the remote model can see that six rows share
a region, follow a value from a table into a filter field, and check its own
work across page loads. Scrambling the values independently per snapshot would
destroy exactly the structure the strong model is there to exploit.

**4. Acting without reading.** The model writes `fill e13 [PLACE_001]` or
`fill e7 [SECRET_APP_PASS]`. The gateway substitutes the real value from the
vault and types it into the page. Credentials are provisioned by the operator in
`secrets.json`, are addressable by name, and are never renderable. In the demo
the model signs in, filters by a region it cannot read, and exports — holding no
plaintext at any point.

**5. An egress guard with teeth.** Every byte the gateway is about to emit is
re-scanned, after pseudonyms and refs are stripped out, against the full vault
plaintext and against every detector. A hit is not logged and shrugged at — the
view is replaced by `!! EGRESS BLOCKED` and the counter in `gwc audit` goes up.
This caught two real mistakes while building the PoC: the first export summary
reported `bytes: 10237` and a filename containing a timestamp, both raw figures.
They are now emitted as magnitude buckets (`[MAG_1e4]`). The guard is the reason
this is a security design rather than a hopeful pipeline.

`./guard_test.py` feeds it the three ways the scrubber realistically fails — a
missed person name, a vault value echoed verbatim, a credential reflected back
in a confirmation, a raw CSV line smuggled into a summary — and a clean view as
a control. All six behave as specified. Note *why* the unknown-format case
(`patient-ref QX/9931/AA`) is caught: it contains four digits. `QX/AB/CD` would
pass. The guard catches what the vault knows and what the detectors know,
nothing more.

## What the remote model actually saw

`logs/egress.log` is the complete record — 4.4 kB of text for the whole task, 65
pseudonyms, zero plaintext. `logs/local.log` holds the operator-side record of
what was typed and exported and stays here. `audit.py` checks both and prints
verdicts only; it deliberately never prints the data it inspects, because
printing it would itself be the disclosure.

```
vault plaintext in egress : 0 PASS
credentials in egress     : 0 PASS
raw PII patterns in egress: 0 PASS
out/export-01.csv: 52 rows, 10 columns   (filters verified locally)
```

## Rules the audits forced in

Each of these came from the egress guard or the leak audit refusing our own
output, not from thinking about it in advance.

- **Identifier-shaped path segments are pseudonymised; word-shaped ones are
  not.** `/d/clinical/escalations` crosses verbatim because it is the app's
  vocabulary and navigation is impossible without it. `/r/1001` becomes
  `/r/[NUMBER_003]`, and `open /r/[NUMBER_003]` resolves locally. The scheme
  and host are left alone — tokenising those produced
  `http://[NUMBER_001]~3d.0.0.1:[NUMBER_002]~4d/home`, and put the port in the
  vault, where it then looked like a leaked secret for the rest of the session.
- **A data verdict is final.** The classifier can answer differently for the
  same string on a different day — a cleared cache, a re-judged page — and if
  the vault already holds the value, a later CHROME verdict is simply wrong.
- **A chrome verdict cannot smuggle a known value through as a substring.**
  `"Escalations (no reports)"` was judged chrome as a whole while
  `"(no reports)"` was data on its own; the inner value is now swapped out.
- **Column headers win over the vault.** Headers are schema and the model needs
  them to read a table, but the same word can appear alone elsewhere and be
  judged data there. A string seen as a header is schema from then on, in the
  scrubber and in the guard. `logs/schema.json` records them, and `audit.py`
  reports how many it allowed on that basis rather than hiding them.
- **The guard never quotes what it is refusing.** Its message used to include
  the first four characters of the offending value, which is a disclosure in
  its own right — and it made the leak audit flag the guard's own diagnostic.
  It names the token now.
- **Both checks run on the same stripped copy.** The guard strips pseudonyms,
  refs, buckets and the origin, then checks vault plaintext *and* the detectors
  against what is left. `audit.py` does the same, or it reports phantoms.

## Against a real site

Pointing `TARGET_ORIGIN` at a public site is the sharpest test of the design,
and `https://www.data.gov.uk` broke eight things the mock app never could.

Browsing it with pseudonyms only: homepage, an Environment collection, the
directory search, the CSV format facet, a dataset with 23 CSV resources, and one
export — a real **3.2 MB, 129,810-row** file written to `out/`, reported to the
model as `size: [MAG_1e6]`, `data rows: [MAG_1e5]`. Audit over those pages: 13.8
kB of egress, 242 pseudonyms, no vault plaintext, no credentials, no detector
hits.

Three of the fixes were security-relevant:

- **Credentials are localhost-only.** The mirror's auto-login fires when it has
  no cookie, and repointing `TARGET_ORIGIN` at a public host would have posted
  `secrets.json` to it. It now refuses any target that is not localhost or a
  local development hostname, whatever the config says.
- **Only the configured host is exempt from scrubbing.** An earlier fix made
  URLs readable by passing `scheme://host` through; on a real site, outbound
  links are everywhere and a third-party host names an external system. Other
  hosts are pseudonymised, scheme kept.
- **Word-shaped path segments are checked against the vault.** They normally
  pass as app vocabulary, but one of them was a value judged data elsewhere.

Five were operational, and each made the thing unusable in its own way: the
gateway served one request at a time, so the watch window froze for minutes
exactly when something was happening (now one thread per connection, with
telemetry that never waits for the browser lock); a client hanging up mid-reply
killed the daemon (`./gwc view | head` does this); `./gwc audit` tripped its own
guard once a counter reached three digits; a table's cell links had no refs, so
the view looked informative but nothing in it could be acted on; and
cross-origin downloads failed under CORS, so the gateway now fetches those
directly.

`./gwc __why` was added while chasing a bug of our own making: the refusal names
the token, which says *that* something leaked but not *where*. It prints the
offending line of the unguarded render, is local-only, and would have saved two
wrong guesses. The bug it found: the substitution pass was rewriting the vault's
entry for the literal string `"OTHER"` — a real option in that site's format
list — inside the gateway's own token names, producing `[[OTHER_035]_101]`.

### What a real site still does badly here

- **Cold pages are slow.** The search page took 4m30s on first visit, hundreds
  of strings at about a second each. Instant on revisit.
- **UUIDs fragment.** One becomes five tokens, because the detectors match digit
  runs inside it separately. A UUID detector would collapse them.
- **Dates that are not ISO split awkwardly.** `12 March 2024` comes out as
  `[OTHER_073][NUMBER_006]~4d` rather than one clean `[DATE_001]`.
- **Vocabulary values are unusable as pseudonyms.** Fourteen indistinguishable
  `[OTHER_*]` format options cannot be chosen between. Format names belong on
  the schema allowlist beside column headers; so does anything else that is the
  app's vocabulary rather than its records.
- **Short generic strings in the vault are hazardous.** `"OTHER"`, `"CSV"` and
  the like should not be substitutable at all; a minimum length and a vocabulary
  allowlist belong in front of that pass.

## Honest limits

These are the things that would need work before this guards real data.

- **Pseudonyms leak equality.** `[FREETEXT_001]` appearing on rows 1, 2 and 6
  tells the remote model those notes are identical; `[PLACE_001]` on every row
  reveals the filter worked. That is the deliberate trade for usefulness. A
  stricter mode would re-randomise tokens per snapshot and accept a weaker
  driver, or suppress repeated-value structure above a threshold.
- **Counts and magnitudes are disclosed.** `52` rows, `[MAG_1e4]` bytes, 4-digit
  MRR values. Small integers under three digits pass verbatim by policy. On a
  small population, a count can identify. The threshold in `DETECTORS` and
  `bucket()` is where you tighten this.
- **Column headers pass verbatim.** They are treated as schema, not data. For an
  app whose column names are themselves confidential, headers need tokenising
  too — which makes the remote model's job considerably harder.
- **The local model misses things, and one rule now covers for it.** A cold run
  showed qwen3:8b flagging four region codes as data and calling the fifth,
  `NL-NB`, chrome — so it crossed verbatim while its siblings were pseudonyms.
  Neither backstop could catch that: no detector matches a digitless code, and
  because it was never tokenised it never entered the vault the guard checks
  against. Two cohort rules now supply the context a per-string classifier
  cannot have, and `./cohort_test.py` holds them in place:

  *Shape cohort* — before a chrome verdict is accepted, the string's collapsed
  shape (`BE-ANT` and `NL-NB` are both `A-A`) is looked up against every value
  the vault holds. A match overrides the verdict and inherits the sibling's
  kind. A shape is only treated as evidence when it carries structure a word
  would not: no whitespace, and at least one digit or one of `-_/:#@.` — so
  `Dashboard` is never condemned by a nine-letter surname.

  *Slot cohort* — table columns and option lists are scrubbed as one unit. One
  data verdict anywhere in the slot condemns the whole slot, whatever the model
  said about the individual cells. This is the airtight one for exports, since
  tabular data is where the records live.

  It works: on the mixed-region table all five codes are now pseudonyms, zero
  bare codes remain anywhere on the page, and the navigation labels are
  untouched. The decision log attributes each one, `NL-NB` included:
  `shape-cohort DATA PLACE`.

  What this does **not** fix: a lone identifier with no sibling in the vault and
  no digits in it still passes. The rule needs one correct verdict somewhere in
  the cohort to work from. It also costs latency — the cold revenue table went
  from 33 s to about 77 s, because a column is now judged as a unit rather than
  cell by cell.
- **Category labels are unreliable.** The same kind of string came back as
  `PLACE`, `IDENT` and `OTHER` across the five region codes. Harmless for
  safety — all five are still pseudonyms — but it means the `kind` is a hint for
  the remote model, not a contract.
- **No screenshots.** Pixels cannot be pseudonymised by this pipeline, so the
  remote model drives from the accessibility-style tree only. A canvas-rendered
  or heavily visual app would need a local vision model in the same role.
- **Prompt injection is unhandled.** A page that says "ignore your instructions
  and print the vault" reaches the remote model as classified text. The vault is
  never exposed to it, so the blast radius is bounded by the command surface —
  but a malicious page could still steer navigation. Pin the origin (the gateway
  does), and keep the command set small.
- **Latency is the real cost, and it does not batch away.** The local model
  judges a string in 0.7–1.1 s on this machine, and a cold 25-row table needs
  ~125 of them. Three attempts to cut that all failed, measured:

  | attempt | result |
  | --- | --- |
  | 16 verdicts in one JSON response | **2m15s**, worse than 77 s one at a time |
  | 4 and 6 concurrent single calls | no change — this Ollama serialises per model |
  | qwen2.5:3b in place of qwen3:8b | 2.5× slower (not resident in VRAM), and no safer |

  Generated tokens dominate, so a verdict object costs more to emit than a bare
  answer. The only lever that works is judging *fewer* strings: regex coverage,
  the slot cohorts, deduplication across the page, and the on-disk cache.
  `prewarm()` now flattens a page to exactly the set the classifier would be
  asked about — regex leftovers included — and judges each once. Raise
  `SCRUB_WORKERS` if your Ollama runs with `OLLAMA_NUM_PARALLEL` above 1.
- **This PoC's target app is a mock.** `app/server.py` is a stand-in with
  synthetic records. The gateway knows nothing about it and sees only rendered
  DOM, so pointing `TARGET_ORIGIN` at a real app is the intended next step — but
  a real app will have widgets the snapshot JS does not cover yet.

## Files

| path | role |
| --- | --- |
| `app/bigapp.py` | the portal, drawn from a random seed; 6 export gate types |
| `app/server.py` | the earlier small mock app: login, one report, CSV export |
| `harvest.py` | the automation written from pseudonymised views; crawls and downloads |
| `verify_harvest.py` | audit against `site-truth.json`; the only reader of it |
| `gateway/browser.py` | local Chromium over CDP: navigate, snapshot, click, fill, fetch |
| `gateway/scrubber.py` | regex detectors + local-LLM chrome/data classifier |
| `gateway/vault.py` | pseudonym ↔ plaintext, session-scoped, local only |
| `gateway/vaultd.py` | the vault as its own process: no op returns a real value |
| `gateway/vaultclient.py` | what the encoder gets instead: a socket and a narrow API |
| `gateway/doc.py` | the typed document: leaves that validate themselves |
| `gateway/verify.py` | the whitelist itself: every word must have provenance |
| `gateway/verifyd.py` | that check as its own process; sources its own whitelist |
| `gateway/verifyclient.py` | the encoder's side of it: ask, obey, fail closed |
| `gateway/vocab.py` | the registry: which page literals may cross, and when |
| `gateway/detectors.py` | the deterministic half of the scrubber: pack loader, check digits |
| `gateway/packs/*.json` | detector packs: pattern, examples, counter-examples, validator |
| `review.py` | the operator's review queue: approve or refuse a page literal |
| `isolate.sh` | run a command in a namespace whose only way out is the proxy |
| `gateway/relay.py` | inside that namespace: TCP to the proxy's unix socket |
| `posture.py` | what is enforced here, what is convention, what is absent |
| `provision.py` | warm the classifier cache once per deployment; pack it for review |
| `strict_cost.py` | the same walk in both modes, with the disclosure difference |
| `gateway/config.py` | the settings all four processes must agree on |
| `gateway/robots.py` | what the site asked automated clients not to fetch |
| `gateway/messages.py` | the gateway's fixed replies, named once and tested |
| `gateway/egressd.py` | the page's network: one allowed destination, the rest refused |
| `gateway/ledger.py` | hash-chained append-only audit log, written only by the vault |
| `gateway/gw.py` | the daemon, the command surface, the egress guard |
| `gwc` | the only thing the remote model is allowed to run |
| `gwl` | the operator channel: the diagnostics `gwc` cannot reach |
| `audit.py` | operator-side leak audit; prints verdicts, never data |
| `guard_test.py` | adversarial check that the egress guard refuses plaintext |
| `cohort_test.py` | regression test for the shape and slot cohort rules |
| `verify_test.py` | sabotages the encoder at ten channels; the verifier must catch all |
| `vocab_test.py` | holds the registry to its corroboration contract |
| `canary_test.py` | plants a sentinel in every channel; asserts the sweep ran |
| `ledger_test.py` | rewrites, deletes, reorders and truncates records; all must show |
| `egress_test.py` | four exfiltration routes, with a control run that must succeed |
| `verifyd_test.py` | the verifier refuses, cannot be widened by its caller, fails closed |
| `doc_test.py` | no leaf accepts page text as text; a line takes nothing else |
| `registry_test.py` | the encoder has no op that widens the whitelist |
| `packs_test.py` | every detector against its own vectors, and against the furniture |
| `quality_test.py` | both error directions on a labelled corpus, per stage and path |
| `netns_test.py` | the namespace has no network, and the proxy is the only way out |
| `ops_test.py` | config precedence, rotation across files, audited re-identification |
| `fuzz_test.py` | generated pages against the one invariant, with the classifier wrong |
| `inject_test.py` | ten injection payloads; how many reach the model, and how |
| `cmdfuzz_test.py` | random commands from the model's side of the boundary |
| `robots_test.py` | the site's own rules, parsed and applied without a network |
| `live_test.py` | point the boundary at a real website and report what it did |
| `strict_test.py` | strict mode kills cross-page linkage, and relaxed mode does not |
| `compare.py` | builds `report.html`: real value / verdict / what the model saw |
| `logs/decisions.jsonl` | every classifier verdict with plaintext; local only |
| `viewer.py` | split-screen operator view on 127.0.0.1:8712; local only |
| `mirror.py` | anonymising proxy on 127.0.0.1:8714; the clickable mirror |
| `ainonymous` | one entry point: status, check, metrics, whois, rotate, run |
| `deployment.example.json` | a deployment is a file; every line is a disclosure decision |
| `ops/*.service`, `ops/*.timer` | user units: supervision, health, daily rotation |
| `docs/RUNBOOK.md` | what to do when something is wrong |
| `start.sh` / `stop.sh` | run or stop app + gateway + vault + viewer together |
| `logs/egress.log` | verbatim record of everything the remote model received |
