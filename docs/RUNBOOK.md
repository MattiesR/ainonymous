# ainonymous — operator runbook

What to do when something is wrong, and what to check before trusting a
deployment. Written for someone who has not read the source.

The one-line version of this system: a remote model drives a browser it cannot
reach, over a command surface that hands it pseudonyms instead of data. If any
part of that is not true on your machine, `./ainonymous posture` says which.

---

## 1. Before you trust it

```bash
./ainonymous status      # what is running
./ainonymous check       # health; exit 0 healthy, 1 degraded, 2 broken
./ainonymous posture     # enforced / conventional / absent, per control
./ainonymous test        # the twelve unit suites, including the fuzzer
```

The five suites that need a stack (or start their own) are not in that run,
and they are the ones that measure the boundary rather than its parts:

```bash
./canary_test.py --serve                     # 22 channels, each with a sentinel
./inject_test.py --serve                     # 10 injection payloads
./.venv/bin/python egress_test.py            # 4 exfiltration routes, with a control
./netns_test.py                              # the namespace really has no network
./.venv/bin/python quality_test.py --full    # both error directions, labelled corpus
./.venv/bin/python fuzz_test.py 500          # a long fuzz run
./.venv/bin/python cmdfuzz_test.py           # random commands from the model side
./live_test.py https://a.real.site/path      # the boundary against a real website
```

`live_test.py` is the one to run before trusting this against an application
you care about. A generated test portal flatters the system; a real site has
irregular markup, a vocabulary nobody reviewed, and a page full of
third-party hosts. It reports what crossed, what the proxy refused, and
whether the site's own robots.txt said not to go there.

Read `posture` properly, not for the summary line. It distinguishes controls
the **kernel or the filesystem** enforces from controls that hold because our
code is correct. Both have value; only the first survives a bug in our code,
and §3 of the implementation plan is a list of twenty-eight times our code was
wrong. In particular:

- if it reports a filesystem without unix permissions, **no control here can
  rest on a file mode** — move `logs/` somewhere that carries them;
- if the vault runs as your own uid, the pseudonym map is readable by anything
  running as you, including the encoder. Set `VAULT_UID`;
- if the ledger's anchor is beside the ledger, copy `logs/ledger.jsonl.head`
  off the machine on a schedule. It is one line.

Then read `deployment.json` (start from `deployment.example.json`). Every line
in it is a disclosure decision, and the two that are wrong by default for a
real deployment are `detector_packs` (add your locale) and `k_anon`.

---

## 2. The model is told nothing / every view is refused

**Symptom.** Every command answers `!! VERIFIER UNREACHABLE` or
`!! VERIFIER REJECTED`.

`UNREACHABLE` means the verifier process is not answering, and the gateway is
failing closed on purpose. Check `./ainonymous status`; the verifier is a child
of the gateway, so restart the gateway (`./ainonymous stop && ./ainonymous
start --warm`). This is the designed behaviour, not a malfunction: a check that
becomes optional when it crashes is not a check.

`REJECTED` means the verifier found a word whose provenance it cannot
establish, and refused the **whole message**. The model is told only the line
number and the length. You get the words:

```bash
tail -20 logs/local.log      # "VERIFIER REJECTED a message:" with the words
```

A rejection is **our** bug, not an attack: the encoder emitted something the
grammar does not cover. (A page *trying* to forge the grammar cannot cause
one: `[`, `]`, `«` and `»` are rewritten in every page string on arrival, so
page text cannot spell a leaf.) Usual causes, in order of likelihood:

1. a new status line or refusal message of ours containing a word nobody added
   to `gateway/verify.py`'s `LEXICON` (that list is a review step on purpose);
2. a page literal that should go through the registry and does not;
3. a count emitted as a figure where policy wants a magnitude bucket.

If the rejection is urgent and the cause is (1), add the word to `LEXICON` —
deliberately, having read it — and restart. Never "fix" a rejection by widening
the vault's approved set: that is the whitelist the verifier exists to enforce.

---

## 3. The guard refused one of our own views

**Symptom.** `!! EGRESS BLOCKED — the gateway refused to emit this view`.

The egress guard found a value the vault holds in text that was about to be
sent. Again: our bug. Find the line:

```bash
./gwl __why
```

It names the token and the line. Fix the encoder path that produced it. Do not
remove the value from the vault.

---

## 4. The audit chain is broken

**Symptom.** `./ainonymous check` reports `CHAIN BROKEN`, or `./gwl __ledger`
does.

```bash
./.venv/bin/python gateway/ledger.py logs/ledger.jsonl --series
```

The message names the file and the record. What it means:

- **"record N was altered"** — that record's MAC does not match its contents.
- **"does not follow the previous one"** — a record was removed, or two were
  reordered.
- **"the chain ends at record N but the head says M"** — the tail was cut.
- **"does not continue the previous file"** — a rotated file was tampered with
  or removed.

A broken chain **cannot be repaired.** Anything that recomputes the MACs is
indistinguishable from the tampering it would be covering up. Archive the file
set, record why, and start a new chain (delete `logs/ledger.jsonl*` and
restart) — with a written note, because an unexplained new chain is itself
suspicious.

The one benign cause: rotating the ledger file from outside while the vault is
running. The vault is the chain's only writer, so rotation goes through it —
`./ainonymous rotate`, never `mv`.

---

## 5. A leak is suspected

Everything the remote model received is in `logs/egress.log`, verbatim, in
order. Everything the boundary decided is in the ledger, by digest.

```bash
# what crossed
grep -n "<the string you are worried about>" logs/egress.log

# did the gateway ever hold that value, and under which pseudonym?
./ainonymous whois '[PERSON_004]'          # recorded in the ledger

# what the local model decided about each string (plaintext; operator only)
grep -n '"class": "CHROME"' logs/decisions.jsonl | tail -40
```

`audit.py` does the sweep for you: it reports how many vault values appear in
the egress transcript and never prints a value.

If a *credential* may have been exposed: the vault types credentials itself and
never returns them, and `logs/local.log` records every attempt including the
refusals (`REFUSED fill …`). Rotate the credential at the source anyway —
`secrets.json` is a file on a machine, and on a filesystem without permissions
it is a file anyone on that machine can read.

If page content reached the model, the question to answer is **which channel**.
`experiments/canaries.json` lists the twenty-two known ones; a leak through a
channel with a canary means a control regressed and `./canary_test.py --serve`
will show it. A leak through a channel with no canary means the inventory is
incomplete: add one, then fix.

---

## 6. The browser is left behind

Chromium outlives a killed gateway, keeps the debug port, and on a snap install
cannot be signalled — not even by its owner.

```bash
./.venv/bin/python -c "import sys; sys.path.insert(0,'gateway'); \
  from browser import close_stale; print(close_stale(9333))"
```

That asks it to exit over the DevTools protocol, which is the only way in. If a
snap scope is wedged: find the pid, read `/proc/<pid>/cgroup` for its
`snap.chromium.…scope`, and `systemctl --user stop` that scope. `./stop.sh`
does the protocol shutdown for you, which is why it should be used instead of
`kill`.

---

## 7. The review queue

The gateway cannot approve a page literal on its own; a machine-shaped literal
earns approval by appearing in two distinct page contexts, and anything else
waits for you.

```bash
./ainonymous review                        # what is waiting, with the evidence
./ainonymous review --approve case_id      # let that exact string cross
./ainonymous review --reject "Jane Doe"    # never, and never ask again
./ainonymous review --approved             # what may cross today
```

Approving a literal lets that exact string cross to the model provider
verbatim, on every page it appears on, until someone removes it. The tool
refuses to approve anything a detector claims.

A refusal sticks, and a withdrawal takes effect in the running session: the
vault re-reads these files when they change.

---

## 8. Upgrading detector packs

Packs live in `gateway/packs/*.json` and are named in `deployment.json`. Each
detector carries its own test vectors.

```bash
./packs_test.py                         # every detector against its vectors
./.venv/bin/python quality_test.py --full   # both error directions, labelled corpus
```

Two things to know before changing a pack:

1. **Order decides ties.** Later packs win, and a broad pattern in `base` will
   otherwise shadow a specific one of yours — the pack then passes its own
   tests and does nothing in place. `packs_test.py` checks this in the
   configuration you deploy, so run it with your pack list.
2. **A pack change does not re-judge what is already pseudonymised.** Values
   minted in this session keep the kind they were given. Start a fresh session
   after a pack change if the kinds matter (they do for the cohort rules).

New patterns need counter-examples, not just examples. A pattern that redacts
the page's furniture gets switched off by whoever is trying to work, and a
switched-off detector protects nothing.

If you change the renderer rather than a pack, run the fuzzer long:
`./.venv/bin/python fuzz_test.py 500`. It generates pages, sets the local
model's verdict to the worst case the design admits, and holds the result to
the one invariant — no page string crosses unmarked. It is the instrument that
found a page writing `[PERSON_001]` into a link and getting a pseudonym leaf
back.

---

## 9. Re-identification

The model reports `[PERSON_004]`; you need the name.

```bash
./ainonymous whois '[PERSON_004]'
```

Every lookup is a ledger record (`reidentified`), because this is the one
operation that undoes the whole system and it should never be quiet.
Credentials are never returned.

Be clear-eyed about what this is: the vault's resolve-a-pseudonym capability
already exists for the encoder, which needs it to build URLs. The audit record
is the control here, and separating the operator's access from the encoder's
needs the uid split that P2 still owes.

---

## 10. Routine maintenance

```bash
./ainonymous rotate      # ledger rotation (through the vault) + retention
./ainonymous metrics     # Prometheus textfile format, counters only
```

Install `ops/*.service` and `ops/*.timer` as **user** units for supervision,
daily rotation and a five-minute health check; the header of
`ops/ainonymous.service` says what it supervises and what it does not.

Set `retain_days` in `deployment.json`. `logs/decisions.jsonl` is a verbatim
record of every string this system has judged, including the ones it judged
sensitive: keeping it forever is a decision, and the default does not make it
for you.

---

## 11. What this system does not do

Stated here rather than discovered later:

- It does not stop the **target application** from receiving data. It already
  has it.
- It does not anonymise. It pseudonymises, and the key is on your machine, so
  under GDPR this is still personal data for you as controller. What the model
  *provider* receives is a question for counsel, not for this file.
- It does not make a classifier correct. The measured residual is published
  (`quality_test.py`): on the reference corpus, one string in forty-four
  crossed as marked prose that should have been pseudonymised. The guarantee
  rests on the grammar and the caps, not on the model being right.
- It does not protect against an attacker with your uid. Several controls are
  `CONVENTIONAL` for exactly that reason, and `posture.py` names them.
