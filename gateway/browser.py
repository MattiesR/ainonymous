"""
Minimal Chrome DevTools Protocol driver -- a real Chromium, driven locally.

Deliberately not a hosted browser tool: every byte of page content must stay on
this machine, so the gateway owns the browser itself.
"""
import json, os, subprocess, time, urllib.request, websocket

CHROME = os.environ.get("CHROME_BIN", "/usr/bin/chromium-browser")
PORT = int(os.environ.get("CDP_PORT", "9333"))

SNAPSHOT_JS = r"""
(() => {
  document.querySelectorAll('[data-gwref]').forEach(e => e.removeAttribute('data-gwref'));
  let i = 0, out = [];
  const ref = el => { const r = 'e' + (++i); el.setAttribute('data-gwref', r); return r; };
  const own = el => Array.from(el.childNodes)
      .filter(n => n.nodeType === 3).map(n => n.textContent).join(' ').trim();

  const seen = new Set();
  document.querySelectorAll('h1,h2,h3,p,li,a,button,input,select,textarea,label,table,td>b,div.kpi').forEach(el => {
    if (seen.has(el)) return;
    const tag = el.tagName.toLowerCase();
    if (tag === 'table') {
      seen.add(el); el.querySelectorAll('*').forEach(c => seen.add(c));
      const headers = Array.from(el.querySelectorAll('thead th')).map(t => t.textContent.trim());
      const rows = Array.from(el.querySelectorAll('tbody tr')).map(
        tr => Array.from(tr.children).map(td => td.textContent.trim()));
      out.push({kind:'table', ref: ref(el), headers, rows});
      // A table summarised as cell text leaves its links unaddressable, and on
      // real sites the download links live inside the cells. Emit them as
      // their own referenced nodes after the table.
      Array.from(el.querySelectorAll('a[href]')).forEach(a => out.push({
        kind:'node', ref: ref(a), tag:'a', inTable: true,
        text: a.textContent.trim().slice(0,160), href: a.getAttribute('href')}));
      return;
    }
    const n = {kind:'node', ref: ref(el), tag, text: own(el) || el.textContent.trim().slice(0,400)};
    if (tag === 'a') n.href = el.getAttribute('href');
    if (tag === 'input' || tag === 'select' || tag === 'textarea') {
      n.name = el.name || null; n.id = el.id || null;
      n.type = el.type || null; n.value = el.value || '';
      if (tag === 'select') n.options = Array.from(el.options).map(o => o.value);
      const lab = el.closest('label'); if (lab) n.label = own(lab) || lab.textContent.trim();
    }
    if (!n.text && !n.name && !n.href) return;
    out.push(n);
  });
  return JSON.stringify({url: location.href, title: document.title, nodes: out});
})()
"""

def _page_ws(port, tries=100):
    for _ in range(tries):
        try:
            tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list"))
            page = [t for t in tabs if t["type"] == "page"]
            if page:
                return page[0]["webSocketDebuggerUrl"]
        except Exception:
            pass
        time.sleep(0.2)
    return None


class Browser:
    @classmethod
    def attach(cls, port=None):
        """A second DevTools connection to a browser someone else launched.

        The vault uses this: it types credentials into the page itself, so the
        encoder never holds them. CDP allows several clients on one target, and
        each gets its own websocket, so the two drivers do not share state.
        """
        port = port or PORT
        self = cls.__new__(cls)
        self.proc = None
        ws_url = _page_ws(port, tries=150)
        if not ws_url:
            raise RuntimeError("no Chromium to attach to")
        self.ws = websocket.create_connection(ws_url, timeout=30)
        self.id = 0
        self.cmd("Runtime.enable")
        return self

    def __init__(self, user_dir):
        self.proc = subprocess.Popen(
            [CHROME, "--headless=new", f"--remote-debugging-port={PORT}",
             f"--user-data-dir={user_dir}", "--no-first-run", "--no-default-browser-check",
             "--disable-gpu", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ws_url = _page_ws(PORT)
        if not ws_url: raise RuntimeError("could not reach Chromium over CDP")
        self.ws = websocket.create_connection(ws_url, timeout=30)
        self.id = 0
        self.cmd("Page.enable"); self.cmd("Runtime.enable")

    def cmd(self, method, **params):
        self.id += 1
        self.ws.send(json.dumps({"id": self.id, "method": method, "params": params}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == self.id:
                if "error" in msg: raise RuntimeError(msg["error"])
                return msg.get("result", {})

    def js(self, expr, await_promise=False):
        r = self.cmd("Runtime.evaluate", expression=expr, returnByValue=True,
                     awaitPromise=await_promise)
        if "exceptionDetails" in r:
            raise RuntimeError(str(r["exceptionDetails"])[:300])
        return r["result"].get("value")

    def goto(self, url):
        self.cmd("Page.navigate", url=url); self.settle()

    def settle(self, timeout=10):
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self.js("document.readyState") == "complete": time.sleep(0.15); return
            time.sleep(0.1)

    def snapshot(self):
        return json.loads(self.js(SNAPSHOT_JS))

    def click(self, ref):
        ok = self.js(f"(()=>{{const e=document.querySelector('[data-gwref=\"{ref}\"]');"
                     f"if(!e)return false;e.click();return true;}})()")
        if not ok: raise RuntimeError(f"no element {ref}")
        self.settle()

    def fill(self, ref, value):
        v = json.dumps(value)
        ok = self.js(f"(()=>{{const e=document.querySelector('[data-gwref=\"{ref}\"]');if(!e)return false;"
                     f"e.focus();e.value={v};e.dispatchEvent(new Event('input',{{bubbles:true}}));"
                     f"e.dispatchEvent(new Event('change',{{bubbles:true}}));return true;}})()")
        if not ok: raise RuntimeError(f"no element {ref}")

    def fetch_text(self, url):
        """Fetch a URL with the page's own cookies, inside the browser."""
        u = json.dumps(url)
        return self.js(f"fetch({u},{{credentials:'include'}}).then(r=>r.text())", await_promise=True)

    def shot(self, width=1100, height=900):
        """Screenshot of the real page. Local consumers only -- pixels cannot be
        pseudonymised, so this never goes near the egress path."""
        self.cmd("Emulation.setDeviceMetricsOverride", width=width, height=height,
                 deviceScaleFactor=1, mobile=False)
        return self.cmd("Page.captureScreenshot", format="jpeg", quality=70)["data"]

    def close(self):
        # ask Chromium to exit over CDP first: a snap-confined browser cannot be
        # signalled from here, so terminate() alone leaves it running forever
        try: self.cmd("Browser.close")
        except Exception: pass
        try: self.ws.close()
        except Exception: pass
        try:
            if self.proc:               # an attached driver launched nothing
                self.proc.terminate()   # a snap wrapper may own the real process
        except (PermissionError, ProcessLookupError):
            pass
