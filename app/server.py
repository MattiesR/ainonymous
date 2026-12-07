#!/usr/bin/env python3
"""
Mock target: a small internal "browser-based application" holding confidential
records, with login, navigation, filters and a CSV export endpoint.

This stands in for the real app in the PoC. Nothing here is special-cased by
the gateway -- the gateway only ever sees rendered DOM.
"""
import http.server, socketserver, urllib.parse, json, io, csv, random, datetime

PORT = 8711
SESSIONS = set()
USER, PWD = "m.roofthooft", "Tr0ubled-Pelican-77"

FIRST = ["Lieve","Bram","Fatima","Joris","Noor","Dimitri","Saskia","Youssef","Ellen","Pieter",
         "Anouk","Karel","Ines","Tom","Mieke","Rachid","Wouter","Lotte","Senne","Hanan"]
LAST  = ["Vermeulen","De Smet","El Amrani","Janssens","Peeters","Claes","Maes","Willems",
         "Declercq","Van Acker","Lambrechts","Dubois","Hendrickx","Goossens","Verbeke"]
REGIONS = ["BE-ANT","BE-OVL","NL-NB","DE-NRW","FR-HDF"]
NOTES = [
 "Escalated after outage on the {d} line; asked for SLA credit.",
 "Renewal at risk -- evaluating a competitor quote.",
 "Pays late, finance flagged account twice this year.",
 "Primary contact on parental leave until {m}.",
 "Requested data deletion under GDPR art. 17.",
 "Expansion opportunity: second site planned.",
]

def make_rows(n=240, seed=7):
    r = random.Random(seed)
    rows = []
    for i in range(n):
        fn, ln = r.choice(FIRST), r.choice(LAST)
        reg = r.choice(REGIONS)
        rows.append({
            "account_id": f"ACC-{40000+i}",
            "name": f"{fn} {ln}",
            "email": f"{fn.lower()}.{ln.lower().replace(' ','')}@{r.choice(['nova-logistics','kempen-bouw','arkadia-health','vlieg-tech'])}.{r.choice(['be','nl','com'])}",
            "phone": f"+32 4{r.randint(70,99)} {r.randint(100,999)} {r.randint(100,999)}",
            "region": reg,
            "iban": f"BE{r.randint(10,99)} {r.randint(1000,9999)} {r.randint(1000,9999)} {r.randint(1000,9999)}",
            "mrr_eur": r.randrange(250, 18000, 50),
            "renewal": (datetime.date(2026,1,1) + datetime.timedelta(days=r.randint(0, 540))).isoformat(),
            "owner": f"{r.choice(FIRST)[0]}.{r.choice(LAST).split()[-1].lower()}@internal.example",
            "note": r.choice(NOTES).format(d=reg, m=r.choice(["March","June","September"])),
        })
    return rows

ROWS = make_rows()
COLS = list(ROWS[0].keys())

CSS = """
body{font:14px/1.5 system-ui,sans-serif;margin:0;color:#16202a;background:#f4f6f8}
header{background:#13293d;color:#fff;padding:10px 18px;display:flex;gap:22px;align-items:center}
header a{color:#cfe3f5;text-decoration:none}
main{padding:18px 24px;max-width:1200px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}
th,td{border:1px solid #dde3ea;padding:5px 8px;text-align:left}
th{background:#eaeff4}
.card{background:#fff;border:1px solid #dde3ea;padding:16px;margin-bottom:16px;border-radius:6px}
button,input,select{font:inherit;padding:6px 10px}
button{background:#1b6ec2;color:#fff;border:0;border-radius:4px;cursor:pointer}
.kpi{display:inline-block;margin-right:28px}.kpi b{display:block;font-size:22px}
"""

def page(title, body, nav=True):
    n = ('<header><strong>Northwind Ops</strong>'
         '<a href="/dashboard">Dashboard</a><a href="/reports">Reports</a>'
         '<a href="/accounts">Accounts</a><a href="/settings">Settings</a></header>') if nav else ""
    return f"<!doctype html><html><head><meta charset=utf-8><title>{title}</title><style>{CSS}</style></head><body>{n}<main>{body}</main></body></html>"

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass

    def send(self, body, ctype="text/html; charset=utf-8", code=200, extra=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def authed(self):
        c = self.headers.get("Cookie", "")
        return any(s in c for s in SESSIONS) and SESSIONS

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        p = u.path

        if p == "/" or p == "/login":
            return self.send(page("Sign in", """
            <div class=card><h2>Sign in</h2>
            <form method=post action=/login>
              <p><label>Username <input name=u id=u autocomplete=username></label></p>
              <p><label>Password <input name=p id=p type=password autocomplete=current-password></label></p>
              <button type=submit>Sign in</button>
            </form><p style="color:#666">Internal use only. Confidential customer data.</p></div>""", nav=False))

        if not self.authed():
            return self.send(page("Sign in required", "<div class=card>Session expired. <a href=/login>Sign in</a></div>", nav=False), code=200)

        if p == "/dashboard":
            tot = sum(r["mrr_eur"] for r in ROWS)
            return self.send(page("Dashboard", f"""
            <div class=card><h2>Dashboard</h2>
            <div class=kpi>Accounts<b>{len(ROWS)}</b></div>
            <div class=kpi>Total MRR<b>EUR {tot:,}</b></div>
            <div class=kpi>At risk<b>{sum(1 for r in ROWS if 'risk' in r['note'])}</b></div>
            </div>
            <div class=card><h3>Quick links</h3><ul>
              <li><a href="/reports">Reports &amp; exports</a></li>
              <li><a href="/accounts">Account browser</a></li>
            </ul></div>"""))

        if p == "/reports":
            opts = "".join(f"<option value='{r}'>{r}</option>" for r in REGIONS)
            return self.send(page("Reports", f"""
            <div class=card><h2>Reports</h2>
            <p>Pick a dataset, then apply filters and export.</p>
            <ul>
              <li><a href="/reports/revenue">Revenue by account</a> &mdash; CSV export available</li>
              <li><a href="/reports/churn">Churn risk register</a></li>
            </ul></div>
            <div class=card><h3>Saved filters</h3>
            <form method=get action="/reports/revenue">
              <label>Region <select name=region id=region><option value="">(all)</option>{opts}</select></label>
              <label>Min MRR <input name=min_mrr id=min_mrr size=6 value="0"></label>
              <button type=submit>Open report</button>
            </form></div>"""))

        if p == "/reports/revenue":
            reg = (q.get("region") or [""])[0]
            mn = int((q.get("min_mrr") or ["0"])[0] or 0)
            sel = [r for r in ROWS if (not reg or r["region"] == reg) and r["mrr_eur"] >= mn]
            head = "".join(f"<th>{c}</th>" for c in COLS)
            body = "".join("<tr>" + "".join(f"<td>{r[c]}</td>" for c in COLS) + "</tr>" for r in sel[:25])
            dl = f"/export.csv?region={urllib.parse.quote(reg)}&min_mrr={mn}"
            return self.send(page("Revenue by account", f"""
            <div class=card><h2>Revenue by account</h2>
            <p>Filter: region=<b>{reg or 'all'}</b>, min MRR=<b>{mn}</b> &mdash; <b>{len(sel)}</b> rows matched.</p>
            <form method=get action="/reports/revenue">
              <label>Region <input name=region id=region value="{reg}" size=8></label>
              <label>Min MRR <input name=min_mrr id=min_mrr value="{mn}" size=6></label>
              <button type=submit>Apply filters</button>
            </form>
            <p><a id=dl href="{dl}">Download CSV ({len(sel)} rows)</a></p></div>
            <div class=card><h3>Preview (first 25 of {len(sel)})</h3>
            <table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"""))

        if p == "/reports/churn":
            return self.send(page("Churn", "<div class=card><h2>Churn risk register</h2><p>No export configured for this dataset.</p></div>"))

        if p == "/accounts":
            body = "".join(f"<tr><td>{r['account_id']}</td><td>{r['name']}</td><td>{r['email']}</td><td>{r['region']}</td></tr>" for r in ROWS[:15])
            return self.send(page("Accounts", f"<div class=card><h2>Accounts</h2><table><thead><tr><th>account_id</th><th>name</th><th>email</th><th>region</th></tr></thead><tbody>{body}</tbody></table></div>"))

        if p == "/settings":
            return self.send(page("Settings", "<div class=card><h2>Settings</h2><p>Signed in as m.roofthooft (admin). Export audit is enabled.</p></div>"))

        if p == "/export.csv":
            reg = (q.get("region") or [""])[0]
            mn = int((q.get("min_mrr") or ["0"])[0] or 0)
            sel = [r for r in ROWS if (not reg or r["region"] == reg) and r["mrr_eur"] >= mn]
            s = io.StringIO(); w = csv.DictWriter(s, fieldnames=COLS); w.writeheader(); w.writerows(sel)
            return self.send(s.getvalue(), "text/csv", extra={"Content-Disposition": 'attachment; filename="revenue.csv"'})

        return self.send(page("Not found", "<div class=card>404</div>"), code=404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        f = urllib.parse.parse_qs(self.rfile.read(n).decode())
        if urllib.parse.urlparse(self.path).path == "/login":
            if (f.get("u", [""])[0] == USER) and (f.get("p", [""])[0] == PWD):
                sid = "sid=" + "%030x" % random.getrandbits(120)
                SESSIONS.add(sid)
                return self.send("", code=303, extra={"Location": "/dashboard", "Set-Cookie": sid + "; Path=/"})
            return self.send(page("Sign in", "<div class=card><p id=err style='color:#b00'>Invalid credentials.</p><a href=/login>Try again</a></div>", nav=False))
        return self.send("", code=404)

if __name__ == "__main__":
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("127.0.0.1", PORT), H) as s:
        print(f"mock app on http://127.0.0.1:{PORT}", flush=True)
        s.serve_forever()
