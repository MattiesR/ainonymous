#!/usr/bin/env python3
"""
Split-screen viewer, for the operator, on this machine.

  left  : the real page as the local side sees it (pixels, real values)
  right : the pseudonymised view the remote model receives, verbatim

It binds to 127.0.0.1 and proxies to the gateway's unix socket. The left pane
is the reason this must never be exposed off the machine, and the reason the
remote model is never shown this page.
"""
import http.server, json, os, socket, socketserver, urllib.parse

PORT = 8712
# the operator's socket: the watch window shows the real page, which the
# model's socket refuses to serve
SOCK = os.environ.get("GW_LOCAL_SOCK",
       os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "privacy-gw-local.sock"))

def gw(line):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(180); s.connect(SOCK); s.sendall(line.encode())
    buf = b""
    while True:
        d = s.recv(1 << 16)
        if not d: break
        buf += d
    s.close()
    return buf.decode()

PAGE = r"""<!doctype html><html><head><meta charset=utf-8>
<title>Watching Claude</title><style>
:root{--bg:#0d1117;--panel:#151b23;--line:#263040;--fg:#e6edf3;--mut:#8b9aa8;
--tok:#d6a6f5;--ok:#7ee2a8;--bad:#ff7b72}
*{box-sizing:border-box}
html,body{margin:0;height:100%}
body{background:var(--bg);color:var(--fg);display:flex;flex-direction:column;
font:13px/1.5 ui-sans-serif,system-ui,sans-serif;overflow:hidden}
header{background:var(--panel);border-bottom:1px solid var(--line);padding:8px 12px;
display:flex;gap:8px;align-items:center;flex-wrap:wrap}
header b{font-size:13px;margin-right:4px}
input{flex:1 1 240px;min-width:160px;background:#0b0f14;color:var(--fg);
border:1px solid var(--line);border-radius:6px;padding:6px 9px;
font:12.5px ui-monospace,Menlo,monospace}
button{background:#22303f;color:var(--fg);border:1px solid var(--line);
border-radius:6px;padding:6px 10px;font-size:12px;cursor:pointer}
button:hover{background:#2c3d50}button.p{background:#1b6ec2;border-color:#1b6ec2}
.stats{color:var(--mut);font-size:11.5px;margin-left:auto;white-space:nowrap}
main{flex:1;display:grid;grid-template-columns:1fr 1fr;gap:1px;
background:var(--line);min-height:0}
section{background:var(--bg);display:flex;flex-direction:column;min-width:0;min-height:0}
h2{margin:0;padding:7px 11px;font-size:11px;text-transform:uppercase;
letter-spacing:.07em;color:var(--mut);border-bottom:1px solid var(--line);
background:var(--panel);display:flex;gap:7px;align-items:center}
.dot{width:7px;height:7px;border-radius:50%}
.body{flex:1;overflow:auto;min-height:0;position:relative}
img{display:block;width:100%;height:auto}
iframe{width:100%;height:100%;border:0;background:#fff;pointer-events:none}
pre{margin:0;padding:10px;font:11.5px/1.5 ui-monospace,Menlo,monospace;
white-space:pre-wrap;word-break:break-word}
.tk{color:var(--tok)}.rf{color:#79c0ff}.bl{color:var(--bad);font-weight:600}
.egress{border-top:1px solid var(--line);height:34%;overflow:auto;background:#0b0f14}
.egress .t{position:sticky;top:0;background:#0b0f14;color:var(--mut);
padding:5px 10px;font-size:10.5px;text-transform:uppercase;letter-spacing:.06em}
#busy{position:absolute;inset:0;display:none;place-items:center;
background:rgba(13,17,23,.9);z-index:5;text-align:center}
#busy.on{display:grid}
.card{font:12px ui-monospace,Menlo,monospace;color:var(--mut)}
.card b{display:block;color:var(--tok);font-size:13px;margin-bottom:5px}
.bar{width:200px;height:3px;background:var(--line);margin:12px auto 0;overflow:hidden}
.bar i{display:block;height:100%;width:40%;background:var(--tok);
animation:s 1.1s linear infinite}
@keyframes s{from{transform:translateX(-100%)}to{transform:translateX(250%)}}
.url{font:11px ui-monospace,Menlo,monospace;color:var(--mut);padding:0 11px 6px}
</style></head><body>
<header><b>Watching Claude</b>
  <button onclick="run('open /login')">login page</button>
  <button onclick="run('fill e4 [SECRET_APP_USER]')">user</button>
  <button onclick="run('fill e7 [SECRET_APP_PASS]')">password</button>
  <button onclick="run('open /home')">home</button>
  <button onclick="run('view')">re-scan</button>
  <input id=c placeholder="gwc command: click e8 | open /d/clinical | export e17"
         onkeydown="if(event.key==='Enter')run(this.value)">
  <button class=p onclick="run(document.getElementById('c').value)">run</button>
  <span class=stats id=st></span></header>
<main>
  <section>
    <h2><span class=dot style="background:var(--bad)"></span>
        what is really there &mdash; Claude never receives this</h2>
    <div class=url id=url></div>
    <div class=body><img id=shot alt=""></div>
  </section>
  <section>
    <h2><span class=dot style="background:var(--ok)"></span>
        the same page after qwen &mdash; this is Claude's whole world</h2>
    <div class=url id=path></div>
    <div class=body>
      <iframe id=f sandbox=""></iframe>
      <div id=busy><div class=card><b id=bt>the local model is reading this page</b>
        every new string judged once; revisits are instant
        <div class=bar><i></i></div>
        <div id=prog style="margin-top:10px"></div></div></div>
    </div>
    <div class=egress><div class=t>verbatim egress &mdash; the text the model is given</div>
      <pre id=view></pre></div>
  </section>
</main>
<script>
const $ = i => document.getElementById(i);
const esc = s => (s||'').replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
function paint(v){
  return esc(v)
    .replace(/\[(?:SECRET_[A-Z0-9_]+|[A-Z][A-Z0-9_]{1,24}_\d{3,}|MAG_1e\d+)\]/g,
             m => '<span class=tk>'+m+'</span>')
    .replace(/\[(e\d+)\]/g, '<span class=rf>[$1]</span>')
    .replace(/(!! EGRESS BLOCKED[^\n]*)/g, '<span class=bl>$1</span>');
}
let busy = false, lastPath = null;
async function run(cmd){
  if(!cmd || busy) return;
  busy = true; $('busy').classList.add('on');
  $('view').innerHTML = '<span style="color:#8b9aa8">running: '+esc(cmd)+'</span>';
  try{ await fetch('/api/cmd?c='+encodeURIComponent(cmd)); }catch(e){}
  busy = false; lastPath = null; tick();
}
async function tick(){
  try{
    const s = await (await fetch('/api/state')).json();
    if(s.shot) $('shot').src = 'data:image/jpeg;base64,'+s.shot;
    // the gateway reports when it is mid-command: show the local model working
    // rather than leaving the window looking frozen for minutes
    if(s.busy){
      $('busy').classList.add('on');
      $('bt').textContent = 'the local model is reading this page';
      $('prog').textContent = s.stats.calls + ' strings judged on this page \u00b7 '
        + s.stats.cached + ' known already';
    } else if(!busy){
      $('busy').classList.remove('on');
      $('prog').textContent = '';
    }
    $('url').textContent = s.url;
    $('view').innerHTML = paint(s.view);
    $('st').textContent = s.stats.vault+' in vault \u00b7 '+s.stats.calls+
      ' judged \u00b7 '+s.stats.cached+' cached \u00b7 '+s.stats.blocked+' blocked';
    const p = (s.url||'').replace(/^https?:\/\/[^/]+/, '') || '/';
    $('path').textContent = p;
    if(p !== lastPath && !busy){
      lastPath = p;
      $('busy').classList.add('on');
      try{
        const r = await fetch('http://127.0.0.1:8714/__render?path='+encodeURIComponent(p));
        $('f').srcdoc = await r.text();
      }catch(e){}
      $('busy').classList.remove('on');
    }
    if(!busy) $('busy').classList.remove('on');
  }catch(e){}
}
tick(); setInterval(tick, 1500);
</script></body></html>"""


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass

    def reply(self, body, ctype):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/":
            return self.reply(PAGE, "text/html; charset=utf-8")
        if u.path == "/api/state":
            try: return self.reply(gw("__state"), "application/json")
            except Exception as e:
                return self.reply(json.dumps({"shot": "", "url": f"gateway down: {e}",
                                              "view": "gateway not running",
                                              "decisions": [], "cmd": "",
                                              "stats": {"vault": 0, "blocked": 0,
                                                        "cached": 0, "calls": 0}}),
                                  "application/json")
        if u.path == "/api/cmd":
            c = urllib.parse.parse_qs(u.query).get("c", [""])[0]
            return self.reply(json.dumps({"out": gw(c)}), "application/json")
        self.reply("not found", "text/plain")

if __name__ == "__main__":
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("127.0.0.1", PORT), H) as s:
        print(f"viewer on http://127.0.0.1:{PORT}  (local only)", flush=True)
        s.serve_forever()
