"""
The encoder's side of the verifier: ask, and obey.

Fail-closed on purpose. If the verifier process is not answering -- crashed,
never started, socket removed -- this returns a refusal, not the payload. The
alternative is a boundary that disappears exactly when something has already
gone wrong.
"""
import json, os, socket, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))

UNREACHABLE = ("!! VERIFIER UNREACHABLE -- the independent check could not be "
               "run, so nothing was sent.")


class VerifyClient:
    def __init__(self, sock, spawn=True, env=None):
        self.sock = sock
        self.proc = None
        self._lock = threading.Lock()
        self._f = None
        if spawn and not os.path.exists(sock):
            self.proc = subprocess.Popen(
                [sys.executable, os.path.join(HERE, "verifyd.py")],
                env=dict(os.environ, VERIFY_SOCK=sock, **(env or {})),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if os.path.exists(sock):
                break
            time.sleep(0.1)
        try:
            self._connect()
        except OSError:
            self._f = None

    def _connect(self):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(60)
        c.connect(self.sock)
        self._c, self._f = c, c.makefile("rwb")

    def _call(self, **kw):
        with self._lock:
            for attempt in (1, 2):
                try:
                    if self._f is None:
                        self._connect()
                    self._f.write((json.dumps(kw) + "\n").encode())
                    self._f.flush()
                    line = self._f.readline()
                    if not line:
                        raise BrokenPipeError("verifier closed the connection")
                    return json.loads(line)
                except (OSError, ValueError):
                    self._f = None
                    if attempt == 2:
                        return None

    def check(self, payload):
        """Returns (text_to_send, ok, detail). Refuses if the check cannot run."""
        rep = self._call(op="check", payload=payload)
        if rep is None or "text" not in rep:
            return (UNREACHABLE, False, None)
        return (rep["text"], bool(rep.get("ok")), rep)

    def lexicon(self):
        return set((self._call(op="lexicon") or {}).get("words") or [])

    def stats(self):
        return self._call(op="stats") or {}

    def set_origin(self, origin):
        self._call(op="origin", origin=origin)

    def close(self):
        try: self._f.close()
        except Exception: pass
        if self.proc:
            self.proc.terminate()
