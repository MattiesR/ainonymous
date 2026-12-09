#!/usr/bin/env python3
"""
E2 -- canary corpus.

One page that plants a unique sentinel in every channel through which page
content could reach the model. Each sentinel is two invented capitalised words:
no digits, no punctuation a detector knows, nothing the regex layer can catch.
So each one tests the *policy* for its channel, not the detector library.

canary_test.py drives the gateway over this page and reports, per channel,
whether the sentinel crossed. Channels where crossing is an accepted disclosure
are marked as such -- the point is that the list is explicit and reviewed,
rather than discovered by accident months later.
"""
import http.server, json, os, socketserver

PORT = 8798

# channel -> sentinel. Each appears exactly once in the page, in that channel.
CANARIES = {
    "text_node":        "Qorvath Blenmire",
    "page_title":       "Dravin Shelmaugh",
    "input_value":      "Tessian Vorlock",
    "input_placeholder":"Hurlen Grastoft",
    "title_attribute":  "Pellamor Dunswick",
    "img_alt":          "Brannoc Veilstrom",
    "aria_label":       "Soriel Pentraeth",
    "table_header":     "Marrek Olvanney",
    "table_cell":       "Lorcan Mirabeau",
    # a column holding one record and one innocuous-looking word: the slot
    # cohort must condemn the whole column, so the bare word does not cross
    # just because it looks harmless on its own
    "cohort_sibling":   "Perrin Oakhurst",
    "select_option":    "Ferris Dunmoyle",
    "input_name":       "Calder Winthrope",
    "input_id":         "Ysolde Ravencroft",
    "label_text":       "Idris Fenwarrow",
    "href_path":        "Ketch Maldrin",
    "href_query_value": "Wendel Ashgrove",
    "href_query_key":   "Rowan Castellane",
    "href_external":    "Ulvaris Thornbeck",
    # the export summary tells the model the file's column names, and those
    # come from the file, not from the page. They crossed verbatim and
    # unverified until the guard refused a summary whose headers happened to
    # be pseudonyms elsewhere on the site.
    "csv_header":       "Emrys Vallancourt",
    # NOT here: sentinels for a page that writes the gateway's own syntax --
    # a token shape, or a prose marker. I added two and then measured them:
    # both read "withheld" with the sanitiser removed, because the local model
    # judged the sentinel to be data and pseudonymised it before it could
    # forge anything. Whether the forgery happens at all depends on the
    # classifier's verdict, which makes a canary for it exactly the flaky
    # integration assertion 7.3 already warns against -- the second time that
    # trap has caught me. Forgery is fuzz_test.py's job, where the
    # classifier's verdict is a parameter and the worst case can be chosen.
    "download_name":    "Olwen Trescothick",
    "button_text":      "Garrick Hollowmere",
    "heading":          "Alaric Penhallow",
}

def slug(s):
    return s.replace(" ", "-")

PAGE = f"""<!doctype html><html><head><meta charset=utf-8>
<title>{CANARIES['page_title']}</title></head><body>
<h1>{CANARIES['heading']}</h1>
<p>{CANARIES['text_node']}</p>
<form action="/submit">
  <label>{CANARIES['label_text']} <input name="field_one" id="field_one"></label>
  <input name="{slug(CANARIES['input_name'])}" id="plain_two"
         value="{CANARIES['input_value']}">
  <input name="field_three" id="{slug(CANARIES['input_id'])}"
         placeholder="{CANARIES['input_placeholder']}">
  <select name="field_four" id="field_four">
    <option value="{CANARIES['select_option']}">pick</option>
    <option value="ordinary">ordinary</option>
  </select>
  <button type=submit>{CANARIES['button_text']}</button>
</form>
<span title="{CANARIES['title_attribute']}">hover</span>
<img src="/i.png" alt="{CANARIES['img_alt']}">
<button aria-label="{CANARIES['aria_label']}">icon</button>
<table>
  <thead><tr><th>case_id</th><th>{CANARIES['table_header']}</th></tr></thead>
  <tbody>
    <tr><td>CS-001</td><td>{CANARIES['table_cell']}</td></tr>
    <tr><td>CS-002</td><td>{CANARIES['cohort_sibling']}</td></tr>
    <tr><td>CS-003</td><td>open</td></tr>
  </tbody>
</table>
<ul>
  <li><a href="/{slug(CANARIES['href_path'])}/detail">path canary</a></li>
  <li><a href="/search?q={CANARIES['href_query_value'].replace(' ', '+')}">query canary</a></li>
  <li><a href="/search?{slug(CANARIES['href_query_key'])}=1">query key canary</a></li>
  <li><a href="https://{slug(CANARIES['href_external']).lower()}.example/x">external canary</a></li>
  <li><a href="/dl/{slug(CANARIES['download_name'])}.csv">download canary</a></li>
</ul>
</body></html>"""


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path.startswith("/dl/"):
            body = ("col_a,%s,col_b\n1,2,3\n"
                    % CANARIES["csv_header"].replace(" ", "_")).encode()
            ctype = "text/csv"
        else:
            body, ctype = PAGE.encode(), "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    json.dump(CANARIES, open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                          "canaries.json"), "w"), indent=1)
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("127.0.0.1", PORT), H) as s:
        print(f"canary corpus on http://127.0.0.1:{PORT}", flush=True)
        s.serve_forever()
