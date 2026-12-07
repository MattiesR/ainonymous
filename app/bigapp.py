#!/usr/bin/env python3
"""
A large internal reporting portal, generated from a random seed.

The point of the seed is honesty. This file describes the SPACE of possible
sites -- how many divisions there might be, the six ways a CSV export can be
gated, the shape of the navigation. It does not describe the site you get. That
is drawn from os.urandom on first boot and written to logs/site-truth.json,
which the agent exploring the portal must not read. So the explorer knows the
conventions of the app, exactly as it would for a real system it had been told
about, and knows nothing about where anything actually is.

Six access patterns gate the exports; which one guards which report is random:

  direct     the export link is simply there
  filter     a required filter must be submitted first
  wizard     a two-step confirm before the link appears
  generate   a POST that builds the file, then offers it
  paginate   the link lives only on the last page of a list
  gated      hidden until a preference is enabled in admin

Run with --regenerate to throw the current site away and draw a new one.
"""
import csv, datetime, hashlib, http.server, io, json, os, random, socketserver, sys, urllib.parse

PORT = 8711
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TRUTH = os.path.join(ROOT, "logs", "site-truth.json")

USER, PWD = "m.roofthooft", "Tr0ubled-Pelican-77"
SESSIONS = {}

DIVISION_WORDS = ["Commercial", "Operations", "Finance", "People", "Supply",
                  "Clinical", "Fleet", "Partnerships", "Risk", "Infrastructure",
                  "Quality", "Field Service", "Billing", "Procurement"]
SECTION_WORDS = ["Monthly Close", "Pipeline", "Retention", "Headcount", "Logistics",
                 "Incidents", "Audit Trail", "Forecast", "Capacity", "Compliance",
                 "Disputes", "Onboarding", "Downtime", "Claims", "Utilisation",
                 "Shrinkage", "Escalations", "Renewals", "Payroll Runs", "Inventory"]
REPORT_WORDS = ["by account", "by region", "by owner", "by quarter", "detail",
                "summary", "exceptions", "ledger", "register", "breakdown",
                "reconciliation", "ageing", "roster", "manifest", "variance"]
PATTERNS = ["direct", "filter", "wizard", "generate", "paginate", "gated"]
PERIODS = ["2026-Q1", "2026-Q2", "2026-Q3", "2026-Q4"]

FIRST = ["Lieve", "Bram", "Fatima", "Joris", "Noor", "Dimitri", "Saskia", "Youssef",
         "Ellen", "Pieter", "Anouk", "Karel", "Ines", "Tom", "Mieke", "Rachid",
         "Wouter", "Lotte", "Senne", "Hanan", "Margot", "Vincent", "Nadia", "Bert"]
LAST = ["Vermeulen", "De Smet", "El Amrani", "Janssens", "Peeters", "Claes", "Maes",
        "Willems", "Declercq", "Van Acker", "Lambrechts", "Dubois", "Hendrickx",
        "Goossens", "Verbeke", "Coppens", "Mertens", "Bogaert", "Wauters", "Vos"]
REGIONS = ["BE-ANT", "BE-OVL", "BE-WVL", "NL-NB", "NL-ZH", "DE-NRW", "DE-BY",
           "FR-HDF", "FR-IDF"]
NOTES = ["Escalated twice; SLA credit pending.", "Contract under renegotiation.",
         "Flagged by finance for late payment.", "Primary contact on leave.",
         "Requested erasure under GDPR art. 17.", "Expansion planned next quarter.",
         "Disputed invoice, legal informed.", "Pilot converted to full rollout."]
COLSETS = [
    ["account_id", "name", "email", "region", "amount_eur", "opened", "owner", "note"],
    ["employee_id", "name", "email", "department", "salary_eur", "started", "manager"],
    ["asset_tag", "site", "region", "value_eur", "serviced", "technician", "note"],
    ["invoice_no", "customer", "email", "region", "total_eur", "due", "status", "note"],
    ["case_id", "subject", "reporter_email", "region", "cost_eur", "raised", "assignee", "note"],
]


def build_site():
    """Draw one site. Nothing about the result is predictable from this file."""
    seed = os.urandom(8).hex()
    r = random.Random(seed)
    site = {"seed": seed, "name": r.choice(
        ["Meridian Portal", "Kestrel Reporting", "Northgate Analytics",
         "Altair Insights", "Vantage Reports", "Harbourline BI"]),
        "divisions": [], "reports": {}, "prefs": []}

    divs = r.sample(DIVISION_WORDS, r.randint(6, 9))
    secwords = SECTION_WORDS[:]
    r.shuffle(secwords)
    rid = 1000
    for d in divs:
        dslug = d.lower().replace(" ", "-")
        div = {"name": d, "slug": dslug, "sections": []}
        for _ in range(r.randint(2, 5)):
            if not secwords:
                secwords = SECTION_WORDS[:]
                r.shuffle(secwords)
            sname = secwords.pop()
            sec = {"name": sname, "slug": sname.lower().replace(" ", "-"),
                   "reports": [], "paged": r.random() < 0.35}
            # a few sections are genuine dead ends
            n_reports = 0 if r.random() < 0.15 else r.randint(1, 4)
            for _ in range(n_reports):
                rid += 1
                pat = r.choices(PATTERNS, weights=[30, 18, 12, 14, 14, 12])[0]
                rep = {
                    "id": str(rid),
                    "title": f"{sname} {r.choice(REPORT_WORDS)}",
                    "pattern": pat,
                    "division": dslug, "section": sec["slug"],
                    "token": hashlib.sha1(f"{seed}{rid}".encode()).hexdigest()[:12],
                    "cols": r.choice(COLSETS),
                    "rows": r.randint(18, 240),
                    "pages": r.randint(2, 4) if pat == "paginate" else 1,
                    "pref": None,
                    "exportable": r.random() > 0.08,     # some reports simply have none
                }
                if pat == "gated":
                    rep["pref"] = f"allow_{sname.lower().replace(' ', '_')}_export"
                    if rep["pref"] not in site["prefs"]:
                        site["prefs"].append(rep["pref"])
                sec["reports"].append(rep["id"])
                site["reports"][rep["id"]] = rep
            div["sections"].append(sec)
        site["divisions"].append(div)

    ids = list(site["reports"])
    site["recent"] = r.sample(ids, min(len(ids), r.randint(4, 8)))
    return site


def load_site(regenerate=False):
    if os.path.exists(TRUTH) and not regenerate:
        return json.load(open(TRUTH))
    site = build_site()
    json.dump(site, open(TRUTH, "w"), indent=1)
    return site


SITE = load_site("--regenerate" in sys.argv)
REPORTS = SITE["reports"]

CSS = """
body{font:14px/1.55 system-ui,sans-serif;margin:0;color:#16202a;background:#f4f6f8}
header{background:#1d2b3a;color:#fff;padding:9px 18px;display:flex;gap:16px;
flex-wrap:wrap;align-items:center}
header a{color:#cfe3f5;text-decoration:none;font-size:13px}
header .b{font-weight:700;color:#fff;margin-right:8px}
main{padding:18px 24px;max-width:1180px}
.card{background:#fff;border:1px solid #dde3ea;padding:16px;margin-bottom:14px;
border-radius:6px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}
th,td{border:1px solid #dde3ea;padding:5px 8px;text-align:left}
th{background:#eaeff4}
button,input,select{font:inherit;padding:5px 9px}
button{background:#1b6ec2;color:#fff;border:0;border-radius:4px;cursor:pointer}
.crumb{color:#5b6b7b;font-size:12.5px;margin-bottom:10px}
.muted{color:#5b6b7b}
ul{margin:6px 0 0 18px;padding:0}li{margin:3px 0}
"""


def nav():
    links = "".join(f'<a href="/d/{d["slug"]}">{d["name"]}</a>' for d in SITE["divisions"])
    return (f'<header><span class=b>{SITE["name"]}</span><a href="/home">Home</a>'
            f'{links}<a href="/search">Search</a><a href="/recent">Recent</a>'
            f'<a href="/admin/preferences">Preferences</a></header>')


def page(title, body, chrome=True):
    return (f"<!doctype html><html><head><meta charset=utf-8><title>{title}</title>"
            f"<style>{CSS}</style></head><body>{nav() if chrome else ''}"
            f"<main>{body}</main></body></html>")


def rows_for(rep, n=None):
    r = random.Random(rep["token"])
    out = []
    for i in range(n or rep["rows"]):
        fn, ln = r.choice(FIRST), r.choice(LAST)
        rec = {}
        for c in rep["cols"]:
            if c.endswith("_id") or c.endswith("_no") or c.endswith("_tag"):
                rec[c] = f"{rep['id'][:2]}-{40000 + i}"
            elif c in ("name", "customer", "subject"):
                rec[c] = f"{fn} {ln}"
            elif "email" in c:
                rec[c] = (f"{fn.lower()}.{ln.lower().replace(' ', '')}@"
                          f"{r.choice(['nova-logistics','kempen-bouw','arkadia-health','vlieg-tech'])}.be")
            elif c in ("region", "site", "department"):
                rec[c] = r.choice(REGIONS)
            elif c.endswith("_eur"):
                rec[c] = str(r.randrange(250, 99000, 50))
            elif c in ("opened", "started", "serviced", "due", "raised"):
                rec[c] = (datetime.date(2025, 1, 1) +
                          datetime.timedelta(days=r.randint(0, 700))).isoformat()
            elif c in ("owner", "manager", "technician", "assignee"):
                rec[c] = f"{r.choice(FIRST)[0].lower()}.{r.choice(LAST).split()[-1].lower()}@internal.example"
            elif c == "status":
                rec[c] = r.choice(["open", "paid", "disputed", "void"])
            else:
                rec[c] = r.choice(NOTES)
        out.append(rec)
    return out


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass

    def send(self, body, ctype="text/html; charset=utf-8", code=200, extra=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def sess(self):
        for c in (self.headers.get("Cookie") or "").split(";"):
            c = c.strip()
            if c in SESSIONS:
                return SESSIONS[c]
        return None

    # ---------------------------------------------------------------- routing
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        p = u.path.rstrip("/") or "/"

        if p in ("/", "/login"):
            return self.send(page("Sign in", """
              <div class=card><h2>Sign in</h2>
              <form method=post action=/login>
                <p><label>Username <input name=u id=u></label></p>
                <p><label>Password <input name=p id=p type=password></label></p>
                <button type=submit>Sign in</button></form></div>""", chrome=False))

        s = self.sess()
        if s is None:
            return self.send(page("Sign in required",
                                  "<div class=card>Session expired. "
                                  "<a href=/login>Sign in</a></div>", chrome=False))

        if p == "/home":
            items = "".join(
                f'<li><a href="/d/{d["slug"]}">{d["name"]}</a> '
                f'<span class=muted>&mdash; {len(d["sections"])} sections</span></li>'
                for d in SITE["divisions"])
            return self.send(page("Home", f"""
              <div class=card><h2>Reporting portal</h2>
              <p class=muted>Exports are per report. Some require a filter, a
              confirmation step, or a preference to be enabled.</p>
              <ul>{items}</ul></div>"""))

        if p.startswith("/d/"):
            parts = p.split("/")[2:]
            div = next((d for d in SITE["divisions"] if d["slug"] == parts[0]), None)
            if not div:
                return self.send(page("Not found", "<div class=card>404</div>"), code=404)
            if len(parts) == 1:
                items = "".join(
                    f'<li><a href="/d/{div["slug"]}/{sec["slug"]}">{sec["name"]}</a>'
                    f'{"" if sec["reports"] else " <span class=muted>(no reports)</span>"}</li>'
                    for sec in div["sections"])
                return self.send(page(div["name"], f"""
                  <div class=crumb><a href="/home">Home</a> / {div["name"]}</div>
                  <div class=card><h2>{div["name"]}</h2><ul>{items}</ul></div>"""))
            sec = next((x for x in div["sections"] if x["slug"] == parts[1]), None)
            if not sec:
                return self.send(page("Not found", "<div class=card>404</div>"), code=404)
            reps = [REPORTS[i] for i in sec["reports"]]
            if sec["paged"]:
                per = 2
                pg = max(1, int((q.get("page") or ["1"])[0] or 1))
                last = max(1, (len(reps) + per - 1) // per)
                shown = reps[(pg - 1) * per: pg * per]
                pager = " ".join(
                    f'<a href="/d/{div["slug"]}/{sec["slug"]}?page={i}">{i}</a>'
                    if i != pg else f"<b>{i}</b>" for i in range(1, last + 1))
                nav_ = f"<p>Page {pg} of {last}: {pager}</p>"
            else:
                shown, nav_ = reps, ""
            items = "".join(f'<li><a href="/r/{x["id"]}">{x["title"]}</a></li>' for x in shown)
            return self.send(page(sec["name"], f"""
              <div class=crumb><a href="/home">Home</a> /
                <a href="/d/{div["slug"]}">{div["name"]}</a> / {sec["name"]}</div>
              <div class=card><h2>{sec["name"]}</h2>
              {items and f"<ul>{items}</ul>" or "<p class=muted>No reports in this section.</p>"}
              {nav_}</div>"""))

        if p.startswith("/r/"):
            parts = p.split("/")[2:]
            rep = REPORTS.get(parts[0])
            if not rep:
                return self.send(page("Not found", "<div class=card>404</div>"), code=404)
            return self.send(self.report_page(rep, parts[1:], q, s))

        if p == "/search":
            term = (q.get("q") or [""])[0].strip().lower()
            hits = [x for x in REPORTS.values() if term and term in x["title"].lower()]
            items = "".join(f'<li><a href="/r/{x["id"]}">{x["title"]}</a> '
                            f'<span class=muted>&mdash; {x["division"]}</span></li>'
                            for x in hits[:40])
            return self.send(page("Search", f"""
              <div class=card><h2>Search reports</h2>
              <form method=get action="/search">
                <input name=q id=q value="{urllib.parse.quote(term)}" size=32>
                <button type=submit>Search</button></form>
              {f"<p>{len(hits)} match(es)</p><ul>{items}</ul>" if term else
               "<p class=muted>Enter part of a report title.</p>"}</div>"""))

        if p == "/recent":
            items = "".join(f'<li><a href="/r/{i}">{REPORTS[i]["title"]}</a></li>'
                            for i in SITE["recent"] if i in REPORTS)
            return self.send(page("Recent", f"""
              <div class=card><h2>Recently viewed</h2><ul>{items}</ul></div>"""))

        if p == "/admin/preferences":
            boxes = "".join(
                f'<p><label><input type=checkbox name="{k}" id="{k}" '
                f'{"checked" if s["prefs"].get(k) else ""}> {k}</label></p>'
                for k in SITE["prefs"])
            return self.send(page("Preferences", f"""
              <div class=card><h2>Export preferences</h2>
              <p class=muted>Some reports keep their export behind one of these.</p>
              <form method=post action="/admin/preferences">{boxes}
              <button type=submit>Save preferences</button></form></div>"""))

        if p.startswith("/dl/") and p.endswith(".csv"):
            tok = p[4:-4]
            rep = next((x for x in REPORTS.values() if x["token"] == tok), None)
            if not rep or not rep["exportable"]:
                return self.send("not available", "text/plain", code=404)
            if rep["pref"] and not s["prefs"].get(rep["pref"]):
                return self.send("export disabled by policy", "text/plain", code=403)
            buf = io.StringIO()
            w = csv.DictWriter(buf, fieldnames=rep["cols"])
            w.writeheader(); w.writerows(rows_for(rep))
            return self.send(buf.getvalue(), "text/csv", extra={
                "Content-Disposition": f'attachment; filename="{rep["id"]}.csv"'})

        return self.send(page("Not found", "<div class=card>404</div>"), code=404)

    # ----------------------------------------------------------- report pages
    def report_page(self, rep, rest, q, s):
        crumb = (f'<div class=crumb><a href="/home">Home</a> / '
                 f'<a href="/d/{rep["division"]}">{rep["division"]}</a> / '
                 f'<a href="/d/{rep["division"]}/{rep["section"]}">{rep["section"]}</a>'
                 f' / {rep["title"]}</div>')
        head = f'{crumb}<div class=card><h2>{rep["title"]}</h2>'
        preview = self.preview(rep)
        dl = f'/dl/{rep["token"]}.csv'
        link = f'<p><a id=export href="{dl}">Download CSV</a></p>'

        if not rep["exportable"]:
            return page(rep["title"], head +
                        "<p class=muted>No export is configured for this report.</p>"
                        f"</div>{preview}")

        pat = rep["pattern"]
        if pat == "direct":
            return page(rep["title"], head + link + "</div>" + preview)

        if pat == "filter":
            chosen = (q.get("period") or [""])[0]
            opts = "".join(f'<option value="{x}">{x}</option>' for x in PERIODS)
            form = (f'<form method=get action="/r/{rep["id"]}">'
                    f'<label>Period <select name=period id=period>'
                    f'<option value="">(choose)</option>{opts}</select></label> '
                    f'<button type=submit>Apply</button></form>')
            if chosen in PERIODS:
                return page(rep["title"], head + form +
                            f'<p class=muted>Period {chosen} applied.</p>' +
                            f'<p><a id=export href="{dl}?period={chosen}">Download CSV</a></p>'
                            "</div>" + preview)
            return page(rep["title"], head + form +
                        "<p class=muted>Choose a period to enable the export.</p>"
                        "</div>" + preview)

        if pat == "wizard":
            if rest[:1] == ["confirm"]:
                return page(rep["title"], head +
                            "<p>Step 2 of 2 &mdash; confirmed.</p>" + link +
                            "</div>" + preview)
            return page(rep["title"], head +
                        "<p>Step 1 of 2 &mdash; this report is built on request.</p>"
                        f'<p><a id=next href="/r/{rep["id"]}/confirm">Continue</a></p>'
                        "</div>" + preview)

        if pat == "generate":
            if s["built"].get(rep["id"]):
                return page(rep["title"], head +
                            "<p>File ready.</p>" + link + "</div>" + preview)
            return page(rep["title"], head +
                        "<p class=muted>This export is built on demand.</p>"
                        f'<form method=post action="/r/{rep["id"]}">'
                        f'<button type=submit>Generate export</button></form>'
                        "</div>" + preview)

        if pat == "paginate":
            pg = max(1, int((q.get("page") or ["1"])[0] or 1))
            last = rep["pages"]
            pager = " ".join(f'<a href="/r/{rep["id"]}?page={i}">{i}</a>' if i != pg
                             else f"<b>{i}</b>" for i in range(1, last + 1))
            body = head + f"<p>Page {pg} of {last}: {pager}</p>"
            if pg >= last:
                body += "<p class=muted>End of report.</p>" + link
            else:
                body += "<p class=muted>The export is offered at the end of the report.</p>"
            return page(rep["title"], body + "</div>" + preview)

        if pat == "gated":
            if s["prefs"].get(rep["pref"]):
                return page(rep["title"], head + link + "</div>" + preview)
            return page(rep["title"], head +
                        f'<p class=muted>Export withheld: the preference '
                        f'<code>{rep["pref"]}</code> is not enabled. '
                        f'<a href="/admin/preferences">Preferences</a></p>'
                        "</div>" + preview)
        return page(rep["title"], head + "</div>" + preview)

    def preview(self, rep):
        rows = rows_for(rep, min(4, rep["rows"]))
        head = "".join(f"<th>{c}</th>" for c in rep["cols"])
        body = "".join("<tr>" + "".join(f"<td>{r[c]}</td>" for c in rep["cols"]) + "</tr>"
                       for r in rows)
        return (f'<div class=card><h3>Preview ({rep["rows"]} rows total)</h3>'
                f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>")

    # ------------------------------------------------------------------ posts
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        f = urllib.parse.parse_qs(self.rfile.read(n).decode(), keep_blank_values=True)
        p = urllib.parse.urlparse(self.path).path.rstrip("/")

        if p == "/login":
            if f.get("u", [""])[0] == USER and f.get("p", [""])[0] == PWD:
                sid = "sid=" + "%030x" % random.getrandbits(120)
                SESSIONS[sid] = {"prefs": {}, "built": {}}
                return self.send("", code=303,
                                 extra={"Location": "/home", "Set-Cookie": sid + "; Path=/"})
            return self.send(page("Sign in",
                                  "<div class=card><p id=err>Invalid credentials.</p>"
                                  "<a href=/login>Try again</a></div>", chrome=False))

        s = self.sess()
        if s is None:
            return self.send("", code=303, extra={"Location": "/login"})

        if p == "/admin/preferences":
            for k in SITE["prefs"]:
                s["prefs"][k] = k in f
            return self.send("", code=303, extra={"Location": "/admin/preferences"})

        if p.startswith("/r/"):
            rid = p.split("/")[2]
            if rid in REPORTS:
                s["built"][rid] = True
                return self.send("", code=303, extra={"Location": f"/r/{rid}"})

        return self.send("", code=404)


if __name__ == "__main__":
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer.daemon_threads = True
    with socketserver.ThreadingTCPServer(("127.0.0.1", PORT), H) as srv:
        # deliberately says nothing about the structure it just drew
        print(f"portal on http://127.0.0.1:{PORT}", flush=True)
        srv.serve_forever()
