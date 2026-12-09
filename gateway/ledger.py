"""
Append-only, hash-chained audit ledger.

Every decision the trust boundary makes is recorded here: what was emitted
(by digest), what the verifier said, every pseudonym minted, every credential
disclosure. The point is not that a log exists -- gw.py already wrote logs --
but that the log cannot be *edited after the fact* without the edit showing.
Each record carries the hash of the previous one, so removing or rewriting a
record breaks the chain from that point on and `verify()` says where.

Two rules the ledger exists to enforce on ourselves:

* It records digests, never values. An audit trail that quotes the data it is
  auditing is one more copy of the data; the hash answers "was it this
  message?" without holding the message. HMAC with a per-session key so a
  digest cannot be confirmed by guessing the plaintext offline either.
* It is opened append-only and never rewritten in place. Rotation is a new
  file whose first record carries the previous file's final hash.

A hash chain cannot, on its own, notice that its own tail was cut off: a
truncated chain is a valid shorter chain. The test suite found exactly that.
So every append also writes a one-line *head* beside the ledger (sequence
number and final mac), and `verify()` holds the chain against it. The head is
the anchor, and an anchor is only worth as much as its distance from the thing
it anchors: copied off the machine, or read out by an operator, it makes
truncation evident. Left beside the ledger it merely means an attacker has to
rewrite two files instead of one. `verify(expect_head=...)` takes an anchor
from anywhere.

This is tamper *evidence*, not tamper proofing: anything running as this user
can truncate the file. Detecting that is the job -- `ledger_test.py` asserts
that every single-record edit, deletion and reordering is caught.
"""
import hashlib, hmac, json, os, secrets, threading, time

GENESIS = "0" * 64


def _canon(rec):
    """Stable bytes for a record, excluding its own hash."""
    return json.dumps({k: rec[k] for k in sorted(rec) if k != "mac"},
                      separators=(",", ":"), sort_keys=True).encode()


class Ledger:
    def __init__(self, path, key=None):
        self.path = path
        self.keyfile = path + ".key"
        self._lock = threading.Lock()
        self.key = key or self._key()
        self.prev, self.seq = self._tail()
        self.headfile = path + ".head"

    def _key(self):
        """Per-session MAC key, readable only by this user.

        A plain hash lets anyone with a guess at the plaintext confirm it from
        the ledger; the MAC means the ledger discloses nothing to a reader who
        does not already hold the key.
        """
        if os.path.exists(self.keyfile):
            return bytes.fromhex(open(self.keyfile).read().strip())
        k = secrets.token_bytes(32)
        fd = os.open(self.keyfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(k.hex())
        return k

    def _tail(self):
        prev, seq = GENESIS, 0
        if os.path.exists(self.path):
            for line in open(self.path):
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                prev, seq = rec.get("mac", prev), rec.get("seq", seq)
        return prev, seq

    def digest(self, text):
        """Keyed digest of a value, for recording without storing."""
        return hmac.new(self.key, (text or "").encode(), hashlib.sha256).hexdigest()[:32]

    def append(self, event, **fields):
        """Record one decision. `fields` are recorded as given, so they must
        hold digests, counts and token names -- never a page value."""
        with self._lock:
            rec = dict(fields)
            # the event name is set last and under a reserved key, so a field
            # called "kind" (a pseudonym's kind, say) cannot displace it
            rec.update({"seq": self.seq + 1, "ts": round(time.time(), 3),
                        "ev": event, "prev": self.prev})
            rec["mac"] = hmac.new(self.key, _canon(rec), hashlib.sha256).hexdigest()
            # append-only: O_APPEND means a concurrent writer cannot overwrite,
            # and the record is flushed before the call returns, so a crash
            # loses nothing that was already acknowledged upstream
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(json.dumps(rec, separators=(",", ":"), sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self.prev, self.seq = rec["mac"], rec["seq"]
            self._write_head()
            return rec["mac"]

    def _write_head(self):
        tmp = self.headfile + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"seq": self.seq, "mac": self.prev}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.headfile)

    def head(self):
        return {"seq": self.seq, "mac": self.prev}


def verify(path, key=None, expect_head=None):
    """Walk the chain, then hold its end against the recorded head.

    Returns (n_records, problems). `expect_head` overrides the head file --
    pass the anchor an operator kept elsewhere.
    """
    keyfile = path + ".key"
    if key is None:
        if not os.path.exists(keyfile):
            return 0, ["no ledger key: the chain cannot be checked"]
        key = bytes.fromhex(open(keyfile).read().strip())
    prev, seq, n, problems = GENESIS, 0, 0, []
    if not os.path.exists(path):
        return 0, ["no ledger file"]
    for i, line in enumerate(open(path), 1):
        line = line.strip()
        if not line:
            continue
        n += 1
        try:
            rec = json.loads(line)
        except Exception:
            problems.append(f"line {i}: not a record")
            break
        want = hmac.new(key, _canon(rec), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, rec.get("mac", "")):
            problems.append(f"line {i}: record {rec.get('seq')} was altered")
            break
        if rec.get("prev") != prev:
            problems.append(f"line {i}: record {rec.get('seq')} does not follow "
                            f"the previous one (chain broken or a record removed)")
            break
        if rec.get("seq") != seq + 1:
            problems.append(f"line {i}: sequence jumped to {rec.get('seq')} "
                            f"(expected {seq + 1})")
            break
        prev, seq = rec["mac"], rec["seq"]

    if not problems:
        want = expect_head
        if want is None and os.path.exists(path + ".head"):
            try:
                want = json.load(open(path + ".head"))
            except Exception:
                problems.append("the head is unreadable")
        if want is None:
            problems.append("no head recorded: a truncated tail cannot be ruled out")
        elif want.get("seq") != seq or want.get("mac") != prev:
            problems.append(
                f"the chain ends at record {seq} but the head says {want.get('seq')}: "
                f"{max(0, (want.get('seq') or 0) - seq)} record(s) were cut from the end")
    return n, problems


if __name__ == "__main__":
    import sys
    p = sys.argv[1] if sys.argv[1:] else os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "ledger.jsonl")
    n, probs = verify(p)
    print(f"{n} records")
    for x in probs:
        print("  " + x)
    print("chain intact" if not probs else "CHAIN BROKEN")
    raise SystemExit(1 if probs else 0)
