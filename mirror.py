#!/usr/bin/env python3
"""
Two browser windows, one trust boundary.

  http://127.0.0.1:8710   LEFT  -- the real application, yours to click
  http://127.0.0.1:8714   RIGHT -- what the remote model sees, display only

The left port is a transparent pass-through to the real app: same bytes, same
cookies, nothing rewritten. Because you browse through it, every navigation is
a request this process sees, so no script has to be injected into the app to
know where you are.

The right port follows. When the left window loads a new page, the follower
fetches that same page, runs every text node and value through the local
scrubber, and displays the result with all interaction stripped out: no links,
no forms, no scripts. You click on the left; the right shows you what would
have crossed the boundary.
"""
import html, http.server, json, os, socketserver, sys, threading, time, urllib.error, urllib.parse, urllib.request
from html.parser import HTMLParser

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "gateway"))
from vault import Vault, TOKEN_RE, shape           # noqa: E402
from scrubber import LocalClassifier, scrub_text, regex_hits   # noqa: E402
import re                                                      # noqa: E402

LEFT_PORT, RIGHT_PORT = 8710, 8714
TARGET  = os.environ.get("TARGET_ORIGIN", "http://127.0.0.1:8711")
VAULT_F = os.path.join(HERE, "logs", "vault.json")
CACHE_F = os.path.join(HERE, "logs", "clf-cache.json")

vault = Vault(VAULT_F)
clf = LocalClassifier(CACHE_F)

SKIP_TAGS = {"script", "style", "title", "noscript"}
SCRUB_ATTRS = {"value", "placeholder", "title", "alt", "aria-label"}
KILL_ATTRS = {"href", "action", "formaction", "onclick", "onsubmit", "onchange",
              "oninput", "target", "src"}


class Nav:
    """Where the left window is, and what it is allowed to see."""
    def __init__(self):
        self.path = "/login"
        self.cookie = ""
        self.version = 0
        self.lock = threading.Lock()
        self.regex_hits = 0
        self.late_fixes = 0
        self.batched = 0

    def record(self, path, cookie):
        with self.lock:
            if path != self.path or (cookie and cookie != self.cookie):
                self.path = path
                self.version += 1
            if cookie:
                self.cookie = cookie

NAV = Nav()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects must reach the browser: the session cookie rides on them."""
    def redirect_request(self, *a, **k): return None

OPENER = urllib.request.build_opener(_NoRedirect)


def fetch(path, cookie=None, body=None):
    req = urllib.request.Request(TARGET + path, data=body,
                                 method="POST" if body is not None else "GET")
    if cookie: req.add_header("Cookie", cookie)
    if body is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        r = OPENER.open(req)
        return r.status, dict(r.getheaders()), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.getheaders()), e.read()


def is_local_target():
    """Only a local development host may ever be sent credentials.

    TARGET_ORIGIN is configurable, and pointing it at a public site is a
    legitimate thing to do -- but the auto-login below would then post the
    contents of secrets.json to somebody else's server. Credentials go to
    localhost and nowhere else, whatever the config says.
    """
    host = TARGET.split("://")[-1].split("/")[0].split(":")[0].lower()
    return (host in ("localhost", "127.0.0.1", "::1", "[::1]")
            or host.endswith((".localhost", ".test")))


def own_session():
    """Sign in on the operator's behalf so the follower can render a page even
    when the left window has not been used yet. Credentials come from the same
    local secrets file the gateway uses; they are never rendered."""
    if not is_local_target():
        return ""                  # a public target is browsed anonymously
    try:
        creds = json.load(open(os.path.join(HERE, "secrets.json")))
    except Exception:
        return ""
    body = urllib.parse.urlencode({"u": creds["APP_USER"], "p": creds["APP_PASS"]}).encode()
    _s, hdrs, _b = fetch("/login", None, body)
    for k, v in hdrs.items():
        if k.lower() == "set-cookie":
            with NAV.lock:
                NAV.cookie = v.split(";")[0]
            return NAV.cookie
    return ""


def scrub(s):
    if not s or not s.strip():
        return s
    NAV.regex_hits += len(regex_hits(s))
    return scrub_text(s, vault, clf)[0]


def scrub_query(qs):
    out = []
    for kv in qs.split("&"):
        k, _, v = kv.partition("=")
        out.append(f"{k}={html.escape(scrub(urllib.parse.unquote_plus(v)))}" if v else k)
    return "&".join(out)


class Collect(HTMLParser):
    """A free first pass over the page: gather every string the local model
    would otherwise be asked about one at a time, so they can go in one batch.
    Strings a detector already handles are left out -- the model never sees
    those anyway."""
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.found, self.skip = [], 0

    def _take(self, v):
        v = re.sub(r"\s+", " ", v or "").strip()
        if v:
            self.found.append(v)      # prewarm() works out what the model needs

    def handle_starttag(self, tag, attrs):
        if tag in SKIP_TAGS or tag in ("script", "noscript"): self.skip += 1
        for k, v in attrs:
            if k in SCRUB_ATTRS and v: self._take(v)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag in SKIP_TAGS or tag in ("script", "noscript"): self.skip -= 1

    def handle_endtag(self, tag):
        if tag in SKIP_TAGS or tag in ("script", "noscript"):
            self.skip = max(0, self.skip - 1)

    def handle_data(self, data):
        if not self.skip: self._take(data)


# ---------------------------------------------------------------- right pane
class Display(HTMLParser):
    """Rebuilds the page pseudonymised AND inert: every navigation and event
    attribute is dropped, inputs are disabled. The right pane is a read-out,
    not a second browser."""
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.out, self.skip, self.n = [], 0, 0
        self.passed = {}        # index in self.out -> string that crossed verbatim

    def handle_starttag(self, tag, attrs, selfclose=False):
        if tag in ("script", "noscript"):
            self.skip += 1
            return
        a = []
        for k, v in attrs:
            if k.lower() in KILL_ATTRS and tag != "link":
                continue
            if v is None:
                a.append(k); continue
            if k in SCRUB_ATTRS:
                nv = scrub(v)
                self.n += nv != v
                v = nv
            a.append(f'{k}="{html.escape(v, quote=True)}"')
        if tag in ("input", "select", "textarea", "button"):
            a.append("disabled")
        self.out.append(f"<{tag}{' ' if a else ''}{' '.join(a)}{'/' if selfclose else ''}>")
        if tag in SKIP_TAGS: self.skip += 1

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs, selfclose=True)
        if tag in SKIP_TAGS: self.skip = max(0, self.skip - 1)

    def handle_endtag(self, tag):
        if tag in ("script", "noscript"):
            self.skip = max(0, self.skip - 1)
            return
        if tag in SKIP_TAGS: self.skip = max(0, self.skip - 1)
        self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if self.skip or not data.strip():
            self.out.append(data if not self.skip else "")
            return
        lead = data[:len(data) - len(data.lstrip())]
        trail = data[len(data.rstrip()):]
        raw = data.strip()
        new = scrub(raw)
        self.n += new != raw
        if new == raw and shape(raw):
            self.passed[len(self.out)] = raw
        self.out.append(lead + html.escape(new) + trail)

    def settle(self):
        """Second pass. A string judged chrome early in the page may have a
        sibling that only reached the vault later -- the option list is read
        before the table that proves what those codes are. Re-check every
        verbatim string against the shapes the vault holds now."""
        fixed = 0
        for i, raw in self.passed.items():
            sib = vault.shapes().get(shape(raw))
            if not sib:
                continue
            seg = self.out[i]
            lead = seg[:len(seg) - len(seg.lstrip())]
            trail = seg[len(seg.rstrip()):]
            self.out[i] = lead + vault.token_for(sib[0], raw) + trail
            fixed += 1
        self.n += fixed
        return fixed

    def handle_comment(self, d): self.out.append(f"<!--{d}-->")
    def handle_decl(self, d): self.out.append(f"<!{d}>")
    def handle_entityref(self, n): self.out.append(f"&{n};")
    def handle_charref(self, n): self.out.append(f"&#{n};")


SHELL = r"""<!doctype html><html><head><meta charset=utf-8>
<title>What Claude sees</title><style>
:root{--bg:#0d1117;--panel:#151b23;--line:#263040;--fg:#e6edf3;--mut:#8b9aa8;
--tok:#d6a6f5;--ok:#7ee2a8}
*{box-sizing:border-box}
html,body{margin:0;height:100%}
body{background:var(--bg);color:var(--fg);display:flex;flex-direction:column;
font:13px/1.5 ui-sans-serif,system-ui,sans-serif}
header{background:var(--panel);border-bottom:2px solid var(--tok);padding:8px 14px;
display:flex;gap:12px;align-items:center;flex-wrap:wrap}
header b{color:var(--tok);font:12px ui-monospace,Menlo,monospace;letter-spacing:.06em}
.path{font:12px ui-monospace,Menlo,monospace;color:var(--fg);background:#0b0f14;
border:1px solid var(--line);border-radius:5px;padding:3px 8px}
.st{color:var(--mut);font-size:12px;margin-left:auto;white-space:nowrap}
.wrap{flex:1;position:relative;min-height:0}
iframe{width:100%;height:100%;border:0;background:#fff;pointer-events:none}
#busy{position:absolute;inset:0;display:none;place-items:center;
background:rgba(13,17,23,.88);z-index:5}
#busy.on{display:grid}
.card{text-align:center;font:13px ui-monospace,Menlo,monospace;color:var(--mut)}
.card b{display:block;color:var(--tok);font-size:15px;margin-bottom:6px}
.bar{width:230px;height:3px;background:var(--line);margin:14px auto 0;overflow:hidden}
.bar i{display:block;height:100%;width:40%;background:var(--tok);
animation:s 1.1s linear infinite}
@keyframes s{from{transform:translateX(-100%)}to{transform:translateX(250%)}}
</style></head><body>
<header><b>WHAT CLAUDE SEES &middot; DISPLAY ONLY</b>
  <span class=path id=path>/</span>
  <span class=st id=st></span></header>
<div class=wrap>
  <iframe id=f sandbox=""></iframe>
  <div id=busy><div class=card><b id=bt>the local model is reading this page</b>
    every new string is judged once &mdash; revisits are instant
    <div class=bar><i></i></div>
    <div id=prog style="margin-top:12px"></div></div></div>
</div>
<script>
let ver = -1, busy = false;
const $ = id => document.getElementById(id);
async function poll(){
  try{
    const s = await (await fetch('/__current')).json();
    $('path').textContent = s.path;
    $('st').textContent = s.vault + ' in vault · ' + s.calls +
      ' qwen calls · ' + s.cached + ' cached';
    if(busy) $('prog').textContent = s.calls + ' strings judged \u00b7 ' +
      s.batches + ' judged, 4 at a time';
    if(s.version !== ver && !busy){
      ver = s.version; busy = true;
      $('bt').textContent = 'the local model is reading ' + s.path;
      $('busy').classList.add('on');
      try{
        const r = await fetch('/__render?v=' + ver);
        $('f').srcdoc = await r.text();
      }catch(e){}
      busy = false; $('busy').classList.remove('on'); $('prog').textContent = '';
    }
  }catch(e){}
}
poll(); setInterval(poll, 700);
</script></body></html>"""


class Right(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass

    def reply(self, body, ctype="text/html; charset=utf-8"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/":
            return self.reply(SHELL)
        if u.path == "/__current":
            return self.reply(json.dumps({
                "path": NAV.path, "version": NAV.version,
                "vault": len(vault.rev), "calls": clf.calls,
                "cached": len(clf.cache), "regex": NAV.regex_hits,
                "late": NAV.late_fixes, "batches": clf.batches,
                "unmatched": clf.unmatched,
            }), "application/json")
        if u.path == "/__render":
            want = urllib.parse.parse_qs(u.query).get("path", [None])[0]
            with NAV.lock:
                path, cookie = (want or NAV.path), NAV.cookie
            if not cookie:
                cookie = own_session()                 # nobody has signed in yet
            status, hdrs, raw = fetch(path, cookie)
            ctype = hdrs.get("Content-Type", "text/html")
            if "text/html" not in ctype:
                return self.reply(
                    "<!doctype html><meta charset=utf-8>"
                    "<body style='font:14px system-ui;padding:24px;color:#333'>"
                    "<p><b>Not an HTML page.</b> On the model's side a download is "
                    "<code>gwc export</code>: the file is written to <code>out/</code> "
                    "on this machine and only its shape is reported.</p>")
            doc = raw.decode("utf-8", "replace")
            c = Collect(); c.feed(doc)
            NAV.batched = clf.prewarm(c.found)      # one or two round trips
            d = Display(); d.feed(doc)
            NAV.late_fixes = d.settle()
            return self.reply("".join(d.out))
        self.reply("not found", "text/plain")


# ----------------------------------------------------------------- left pane
class Left(http.server.BaseHTTPRequestHandler):
    """Transparent pass-through. Records where you went; changes nothing."""
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass

    def relay(self, body=None):
        status, hdrs, raw = fetch(self.path, self.headers.get("Cookie"), body)
        cookie = self.headers.get("Cookie", "")
        for k, v in hdrs.items():
            if k.lower() == "set-cookie":
                cookie = v.split(";")[0]
        if "text/html" in hdrs.get("Content-Type", "") or status in (301, 302, 303):
            dest = hdrs.get("Location", self.path)
            NAV.record(dest if status in (301, 302, 303) else self.path, cookie)
        self.send_response(status)
        for k, v in hdrs.items():
            if k.lower() in ("content-type", "set-cookie", "location",
                             "content-disposition"):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self): self.relay()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self.relay(self.rfile.read(n))


def serve(cls, port, label):
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer.daemon_threads = True
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", port), cls)
    print(f"{label} on http://127.0.0.1:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    threading.Thread(target=serve, args=(Right, RIGHT_PORT, "right (what Claude sees)"),
                     daemon=True).start()
    serve(Left, LEFT_PORT, "left  (the real app)")
