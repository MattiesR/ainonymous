#!/usr/bin/env python3
"""
Build a local side-by-side report: the real string, which stage judged it,
and what the remote model actually received.

Writes report.html next to this script. The file holds plaintext, so it is a
local artefact by design -- open it in a browser, do not upload it.
"""
import html, json, os, collections

ROOT = os.path.dirname(os.path.abspath(__file__))
dec = [json.loads(l) for l in open(os.path.join(ROOT, "logs", "decisions.jsonl"))]
vault = json.load(open(os.path.join(ROOT, "logs", "vault.json")))
rev, fwd = vault["rev"], vault["fwd"]
real_to_token = {k.split("\x00", 1)[1]: v for k, v in fwd.items()}
egress = open(os.path.join(ROOT, "logs", "egress.log")).read()

rows, seen = [], set()
for d in dec:
    if d["text"] in seen: continue
    seen.add(d["text"])
    tok = real_to_token.get(d["text"].strip())
    rows.append({"text": d["text"], "by": d["by"], "cls": d["class"],
                 "kind": d["kind"], "token": tok})

rows.sort(key=lambda r: (r["cls"] == "CHROME", r["by"], r["kind"], r["text"].lower()))
n_chrome = sum(r["cls"] == "CHROME" for r in rows)
n_qwen = sum(r["by"] == "qwen" and r["cls"] == "DATA" for r in rows)
n_regex = sum(r["by"] == "regex" for r in rows)
kinds = collections.Counter(r["kind"] for r in rows if r["cls"] == "DATA")

def esc(s, n=90):
    s = s if len(s) <= n else s[:n - 1] + "…"
    return html.escape(s)

trs = []
for r in rows:
    if r["cls"] == "CHROME":
        verdict = '<span class="t chrome">chrome</span>'
        got = f'<span class="pass">{esc(r["text"])}</span>'
    else:
        verdict = f'<span class="t data">data · {html.escape(r["kind"].lower())}</span>'
        got = f'<span class="tok">{html.escape(r["token"] or "[redacted]")}</span>'
    stage = ("local LLM &middot; qwen3:8b" if r["by"] == "qwen" else "regex detector")
    trs.append(f"<tr><td class=src>{esc(r['text'])}</td><td class=stage>{stage}</td>"
               f"<td>{verdict}</td><td class=got>{got}</td></tr>")

HTML = f"""<!doctype html><html><head><meta charset=utf-8>
<title>What the remote model saw</title>
<style>
:root{{--bg:#f6f7f9;--fg:#16202a;--mut:#5b6b7b;--card:#fff;--line:#dde3ea;
--tok:#7a3e9d;--tokbg:#f3e9fb;--pass:#1f6f43;--passbg:#e8f6ee;--chip:#eef2f6}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0f1419;--fg:#e6edf3;--mut:#8b9aa8;
--card:#161c23;--line:#2a333d;--tok:#d6a6f5;--tokbg:#2b1d38;--pass:#7ee2a8;--passbg:#14301f;--chip:#1e262f}}}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.55 ui-sans-serif,system-ui,-apple-system,sans-serif}}
.wrap{{max-width:1080px;margin:0 auto;padding:40px 20px 80px}}
h1{{font-size:26px;margin:0 0 6px;letter-spacing:-.01em}}
.sub{{color:var(--mut);margin:0 0 28px;max-width:62ch}}
.kpis{{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:28px}}
.kpi{{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:12px 16px;min-width:150px;flex:1 1 150px}}
.kpi b{{display:block;font-size:24px;line-height:1.2}}
.kpi span{{color:var(--mut);font-size:13px}}
h2{{font-size:17px;margin:34px 0 10px}}
table{{width:100%;border-collapse:collapse;background:var(--card);
border:1px solid var(--line);border-radius:10px;overflow:hidden;font-size:13.5px}}
th{{text-align:left;background:var(--chip);color:var(--mut);font-weight:600;
padding:9px 12px;border-bottom:1px solid var(--line);font-size:12px;
text-transform:uppercase;letter-spacing:.04em}}
td{{padding:8px 12px;border-bottom:1px solid var(--line);vertical-align:top}}
tr:last-child td{{border-bottom:0}}
.src{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;max-width:40ch;word-break:break-word}}
.stage{{color:var(--mut);white-space:nowrap;font-size:12.5px}}
.t{{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;white-space:nowrap}}
.chrome{{background:var(--passbg);color:var(--pass)}}
.data{{background:var(--tokbg);color:var(--tok)}}
.got{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}
.tok{{color:var(--tok);background:var(--tokbg);padding:1px 6px;border-radius:5px}}
.pass{{color:var(--pass)}}
pre{{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:16px;overflow:auto;font-size:12.5px;line-height:1.5;
font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}
.note{{color:var(--mut);font-size:13.5px;max-width:70ch}}
@media(max-width:700px){{.stage{{display:none}}th:nth-child(2){{display:none}}}}
</style></head><body><div class=wrap>
<h1>What the remote model saw</h1>
<p class=sub>Every string on the page, the stage that judged it, and the value that
crossed the trust boundary. Left column stays on this machine; right column is
what a remote model receives.</p>

<div class=kpis>
  <div class=kpi><b>{len(rows)}</b><span>distinct strings judged</span></div>
  <div class=kpi><b>{n_regex}</b><span>caught by regex</span></div>
  <div class=kpi><b>{n_qwen}</b><span>called data by qwen3:8b</span></div>
  <div class=kpi><b>{n_chrome}</b><span>passed as chrome</span></div>
  <div class=kpi><b>{len(egress)}</b><span>chars of egress total</span></div>
</div>

<h2>String-by-string</h2>
<table><thead><tr><th>real value (local only)</th><th>judged by</th>
<th>verdict</th><th>what the model received</th></tr></thead>
<tbody>{''.join(trs)}</tbody></table>

<h2>Categories assigned</h2>
<p class=note>{', '.join(f'{k.lower()}: {v}' for k, v in kinds.most_common())}</p>

<h2>The transcript, verbatim</h2>
<p class=note>This is the complete record of what crossed the boundary during the
run &mdash; no screenshots, no HTML, no cell values.</p>
<pre>{html.escape(egress)}</pre>
</div></body></html>"""

open(os.path.join(ROOT, "report.html"), "w").write(HTML)
print(f"report.html written: {len(rows)} strings, {n_chrome} chrome, "
      f"{n_regex} regex-caught, {n_qwen} qwen-flagged")
