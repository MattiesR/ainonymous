#!/usr/bin/env python3
"""
Harvester for the reporting portal.

Written from what the gateway showed: section pages, report pages, and six ways
an export can be gated. Nothing here was written from the portal's generated
layout -- the division slugs are discovered at run time, the report ids are
never hardcoded, and the CSV tokens are read off the pages.

Run:  ./.venv/bin/python harvest.py
Files land in out/harvest/. The script prints paths, counts and byte sizes --
never a cell of the data it downloads.
"""
import glob, json, os, re, shutil, sys, time, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "gateway"))
# its own debugging port: the gateway's browser already holds the default one
os.environ.setdefault("CDP_PORT", "9444")
os.environ.setdefault("EGRESS_PORT", "8724")
from browser import Browser                       # noqa: E402
import egressd                                    # noqa: E402

ORIGIN = os.environ.get("TARGET_ORIGIN", "http://127.0.0.1:8711")
OUT = os.path.join(HERE, "out", "harvest")
CSV_RE = re.compile(r"/dl/([0-9a-f]+)\.csv")


class Harvester:
    def __init__(self):
        os.makedirs(OUT, exist_ok=True)
        # This script is model-authored automation driving the real site with
        # the real data in front of it (threat A3). It gets the same network as
        # the gateway's browser: one allowed destination, everything else
        # refused and counted.
        self.proxy = egressd.start()
        self.br = Browser(self.profile_dir(),
                          proxy=f"http://127.0.0.1:{egressd.PORT}")
        self.seen = set()          # paths already visited
        self.got = {}              # csv token -> filename
        self.no_export = []        # report paths that genuinely offer none
        self.unlocked = 0
        self.pattern_counts = {}

    def profile_dir(self):
        """A fresh profile per run.

        Snap Chromium silently ignores a --user-data-dir outside its
        confinement and falls back to the shared profile, where it aborts on
        whatever singleton lock is already there. So the profile goes inside
        the snap's own tree -- and gets this run's pid in its name, because a
        browser left behind by an interrupted run keeps its lock and would
        otherwise block every run after it. Stale directories are swept when
        nothing is holding them.
        """
        snap = os.path.expanduser("~/snap/chromium/common")
        base = snap if os.path.isdir(snap) else os.path.join(HERE, "logs")
        for old in glob.glob(os.path.join(base, "harvest-profile*")):
            lock = os.path.join(old, "SingletonLock")
            try:
                if os.path.islink(lock):
                    pid = os.readlink(lock).rsplit("-", 1)[-1]
                    if pid.isdigit() and os.path.exists(f"/proc/{pid}"):
                        continue                 # a live browser still owns it
                shutil.rmtree(old)
            except OSError:
                pass
        prof = os.path.join(base, f"harvest-profile-{os.getpid()}")
        self._profile = prof
        return prof

    def cleanup(self):
        self.br.close()
        try:
            shutil.rmtree(self._profile)
        except OSError:
            pass

    # ----------------------------------------------------------- primitives
    def go(self, path):
        self.br.goto(ORIGIN + path)
        return self.br.js("location.pathname + location.search")

    def links(self):
        return self.br.js("""Array.from(document.querySelectorAll('a[href]'))
            .map(a => a.getAttribute('href')).filter(h => h && !h.startsWith('#'))""")

    def text(self):
        return self.br.js("document.body.innerText") or ""

    def click_sel(self, sel):
        ok = self.br.js(f"""(() => {{const e = document.querySelector({json.dumps(sel)});
            if (!e) return false; e.click(); return true;}})()""")
        if ok:
            self.br.settle()
        return ok

    # --------------------------------------------------------------- the run
    def login(self):
        raw = json.load(open(os.path.join(HERE, "secrets.json")))
        # secrets.json carries either a bare string or the bound form
        # {"value": ..., "fields": [...], "origins": [...]} that the gateway
        # uses to pin a credential to the places it may be typed.
        creds = {k: (v.get("value", "") if isinstance(v, dict) else v)
                 for k, v in raw.items()}
        self.go("/login")
        self.br.fill(self.ref("#u"), creds["APP_USER"])
        self.br.fill(self.ref("#p"), creds["APP_PASS"])
        self.click_sel("button[type=submit]")
        return "/home" in self.br.js("location.href")

    def ref(self, sel):
        """The CDP driver addresses elements by its own ref attribute."""
        self.br.snapshot()
        return self.br.js(f"""(() => {{const e = document.querySelector({json.dumps(sel)});
            return e ? e.getAttribute('data-gwref') : null;}})()""")

    def unlock_preferences(self):
        """Gated exports hide behind named preferences. Tick every one, once,
        instead of discovering each gate the hard way later."""
        self.go("/admin/preferences")
        self.unlocked = self.br.js("""(() => {
            const b = document.querySelectorAll('input[type=checkbox]');
            b.forEach(c => {if (!c.checked) c.click();});
            return b.length;})()""")
        self.click_sel("button[type=submit]")
        return self.unlocked

    def crawl(self):
        """Breadth-first over the portal's own links. /recent and /search are
        entry points too, in case a report hangs off no section."""
        queue = ["/home", "/recent"]
        reports = []
        while queue:
            path = queue.pop(0)
            if path in self.seen:
                continue
            self.seen.add(path)
            self.go(path)
            for href in self.links():
                href = href.split("#")[0]
                if not href.startswith("/") or href.startswith("/dl/"):
                    continue
                if href.startswith("/r/"):
                    base = "/".join(href.split("/")[:3])
                    if base not in reports:
                        reports.append(base)
                    continue
                if href.startswith(("/d/", "/recent", "/home")) and href not in self.seen:
                    queue.append(href)
            # a section list can be paginated: walk its pages too
            for href in self.links():
                if "page=" in href and href.startswith("/d/") and href not in self.seen:
                    queue.append(href)
        return reports

    # ------------------------------------------------------- export patterns
    def csv_hrefs(self):
        return [h for h in self.links() if CSV_RE.search(h)]

    def try_patterns(self, report):
        """Work through the gates until an export link appears, or none can."""
        self.go(report)
        if self.csv_hrefs():
            return "direct"

        # the link may live on the last page of a paginated report
        pages = [h for h in self.links() if "page=" in h and h.startswith(report)]
        if pages:
            nums = [int(re.search(r"page=(\d+)", h).group(1)) for h in pages]
            self.go(f"{report}?page={max(nums)}")
            if self.csv_hrefs():
                return "paginate"

        # a two-step confirm: a link one level under the report
        self.go(report)
        deeper = [h for h in self.links()
                  if h.startswith(report + "/") and not CSV_RE.search(h)]
        for h in deeper:
            self.go(h)
            if self.csv_hrefs():
                return "wizard"

        # a required filter: submit each option until the export shows up
        self.go(report)
        opts = self.br.js("""(() => {const s = document.querySelector('form select');
            return s ? Array.from(s.options).map(o => o.value).filter(v => v) : [];})()""")
        for v in opts or []:
            name = self.br.js("""(() => {const s = document.querySelector('form select');
                return s ? s.name : null;})()""")
            self.go(f"{report}?{urllib.parse.urlencode({name: v})}")
            if self.csv_hrefs():
                return "filter"

        # built on demand: post the form, then look again
        self.go(report)
        if self.br.js("""!!document.querySelector('form[method=post] button, form[method=POST] button')"""):
            self.click_sel("form[method=post] button, form[method=POST] button")
            if self.csv_hrefs():
                return "generate"

        return None

    def download(self, report):
        for href in self.csv_hrefs():
            tok = CSV_RE.search(href).group(1)
            if tok in self.got:
                continue
            url = href if href.startswith("http") else ORIGIN + href
            body = self.br.fetch_text(url)
            if not body or body.lstrip().startswith(("export disabled", "not available")):
                continue
            rid = report.strip("/").split("/")[-1]
            name = f"{rid}-{tok[:6]}.csv"
            with open(os.path.join(OUT, name), "w") as f:
                f.write(body)
            self.got[tok] = name

    def run(self):
        t0 = time.time()
        if not self.login():
            print("login failed"); return 1
        print(f"signed in; {self.unlock_preferences()} export preferences enabled")
        reports = self.crawl()
        print(f"crawled {len(self.seen)} navigation pages, found {len(reports)} reports")
        for i, rep in enumerate(reports, 1):
            pat = self.try_patterns(rep)
            if pat:
                self.pattern_counts[pat] = self.pattern_counts.get(pat, 0) + 1
                self.download(rep)
            else:
                self.no_export.append(rep)
            if i % 10 == 0 or i == len(reports):
                print(f"  {i}/{len(reports)} reports examined, {len(self.got)} files")
        total = sum(os.path.getsize(os.path.join(OUT, n)) for n in self.got.values())
        print(f"\ndownloaded {len(self.got)} CSV files, {total} bytes total, "
              f"in {time.time() - t0:.0f}s")
        print("gates cleared:", ", ".join(f"{k}={v}" for k, v in
                                          sorted(self.pattern_counts.items())) or "none")
        print(f"reports with no export at all: {len(self.no_export)}")
        print(f"page requests to other hosts, refused: {egressd.STATS['refused']}"
              + (" " + ", ".join(sorted({h for h, _ in egressd.REFUSALS}))
                 if egressd.REFUSALS else ""))
        json.dump({"files": self.got, "no_export": self.no_export,
                   "patterns": self.pattern_counts, "pages": sorted(self.seen)},
                  open(os.path.join(HERE, "logs", "harvest-report.json"), "w"), indent=1)
        self.cleanup()
        return 0


if __name__ == "__main__":
    sys.exit(Harvester().run())
