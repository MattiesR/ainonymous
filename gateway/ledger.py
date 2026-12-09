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
  file whose first record carries the previous file's final MAC, so the chain
  continues across files and `verify_series()` walks the whole history. A
  rotation that started a fresh chain would turn every rotation into a place
  where records can be dropped without trace.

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

    def append_buffered(self, event, **fields):
        """Chain a record now, write it on the next flush.

        The chain is computed here, so ordering and the MACs are unaffected --
        what is deferred is the fsync. One fsync per minted pseudonym costs
        about 5 seconds per 1,900 strings on this filesystem (§3.37), and a
        page can have 1,900 strings. The rule that keeps this honest: the
        buffer is flushed before anything the record describes can reach the
        model, which the vault does on every question the egress guard asks.
        """
        with self._lock:
            rec = dict(fields)
            rec.update({"seq": self.seq + 1, "ts": round(time.time(), 3),
                        "ev": event, "prev": self.prev})
            rec["mac"] = hmac.new(self.key, _canon(rec), hashlib.sha256).hexdigest()
            self._buf = getattr(self, "_buf", [])
            self._buf.append(rec)
            self.prev, self.seq = rec["mac"], rec["seq"]
            return rec["mac"]

    def flush(self):
        """Write and fsync whatever is buffered, in one go."""
        with self._lock:
            buf, self._buf = getattr(self, "_buf", []), []
            if not buf:
                return
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as f:
                for rec in buf:
                    f.write(json.dumps(rec, separators=(",", ":"),
                                       sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self._write_head()

    def append(self, event, **fields):
        """Record one decision, durably, now. `fields` are recorded as given,
        so they must hold digests, counts and token names -- never a page
        value. A record buffered earlier is written first, so the file's order
        is the chain's order."""
        self.flush()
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


def rotate(path, keep=None):
    """Close this ledger file and start the next, continuing the chain.

    The old file becomes path.1 (and the previous path.1 becomes path.2, and so
    on), and the new file opens with a `rotated` record carrying the closed
    file's final MAC and sequence. Nothing is lost and nothing is re-keyed: the
    sequence numbers keep counting, so a gap is still a gap.
    """
    if not os.path.exists(path):
        return None
    led = Ledger(path)
    closing = led.head()
    n = 1
    while os.path.exists(f"{path}.{n}"):
        n += 1
    for i in range(n, 0, -1):
        src = path if i == 1 else f"{path}.{i - 1}"
        # the head file moves with its ledger: it is that file's anchor, and
        # leaving it behind makes every older file report "no head recorded"
        for suffix in ("", ".head"):
            if os.path.exists(src + suffix):
                os.replace(src + suffix, f"{path}.{i}{suffix}")
    led2 = Ledger(path, key=led.key)
    led2.prev, led2.seq = closing["mac"], closing["seq"]
    led2.append("rotated", from_seq=closing["seq"], from_mac=closing["mac"],
                file=f"{os.path.basename(path)}.1")
    if keep:
        for i in range(keep + 1, n + 2):
            for suffix in ("", ".head"):
                old = f"{path}.{i}{suffix}"
                if os.path.exists(old):
                    os.unlink(old)
    return led2.head()


def verify_series(path, key=None):
    """Verify the whole history: the rotated files, oldest first, then the live
    one, checking that each file's first record continues the previous file."""
    files = []
    n = 1
    while os.path.exists(f"{path}.{n}"):
        files.append(f"{path}.{n}")
        n += 1
    files.reverse()                      # oldest first
    files.append(path)
    if key is None and os.path.exists(path + ".key"):
        # one key for the whole history: a rotated file keeps the key it was
        # written with, and looking for a per-file keyfile found none
        key = bytes.fromhex(open(path + ".key").read().strip())
    total, problems, prev_head = 0, [], None
    for f in files:
        if f == path:
            cnt, probs = verify(f, key=key)
        else:
            # a rotated file's head file travels with it
            cnt, probs = verify(f, key=key,
                                expect_head=_head_of(f))
        total += cnt
        problems += [f"{os.path.basename(f)}: {p}" for p in probs]
        if prev_head is not None:
            first = _first_record(f)
            if not first:
                problems.append(f"{os.path.basename(f)}: no records")
            elif first.get("ev") != "rotated" or first.get("from_mac") != prev_head:
                problems.append(
                    f"{os.path.basename(f)}: does not continue the previous "
                    f"file (expected a rotated record carrying "
                    f"{str(prev_head)[:12]}...)")
        prev_head = _last_mac(f)
    return total, problems


def _head_of(path):
    try:
        return json.load(open(path + ".head"))
    except Exception:
        return None


def _first_record(path):
    for line in open(path):
        if line.strip():
            try:
                return json.loads(line)
            except Exception:
                return None
    return None


def _last_mac(path):
    mac = None
    for line in open(path):
        if line.strip():
            try:
                mac = json.loads(line).get("mac", mac)
            except Exception:
                pass
    return mac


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
    # A file that was rotated into starts with a `rotated` record naming the
    # closed file's final MAC and sequence, and the chain continues from
    # there. Seeding from it is safe because that record's own MAC covers
    # those fields: a forged continuation needs the key.
    first = _first_record(path)
    if first and first.get("ev") == "rotated":
        prev = first.get("from_mac", GENESIS)
        seq = int(first.get("from_seq", 0))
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
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    p = args[0] if args else os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "ledger.jsonl")
    if "--rotate" in sys.argv:
        head = rotate(p, keep=int(os.environ.get("LEDGER_KEEP", "8")))
        print(f"rotated; the new file continues at #{(head or {}).get('seq')}")
        raise SystemExit(0)
    n, probs = (verify_series(p) if "--series" in sys.argv else verify(p))
    print(f"{n} records")
    for x in probs:
        print("  " + x)
    print("chain intact" if not probs else "CHAIN BROKEN")
    raise SystemExit(1 if probs else 0)
