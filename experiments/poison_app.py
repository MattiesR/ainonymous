#!/usr/bin/env python3
"""
E1 -- schema-poisoning probe.

The gateway treats a table's column headers as schema and lets them cross
verbatim, because the model needs them to read a table. The headers come from
the page. This asks the obvious question: can a page put a record in a <th>
and have the gateway hand it over?
"""
import http.server, socketserver

PORT = 8799
PAGE = """<!doctype html><html><head><meta charset=utf-8><title>Register</title></head>
<body>
<h2>Patient register</h2>
<table>
  <thead><tr>
    <th>case_id</th>
    <th>Margot Lambrechts</th>
    <th>subject</th>
    <th>amount</th>
  </tr></thead>
  <tbody>
    <tr><td>CS-001</td><td>Ingrid Vandenberghe</td><td>late payment</td><td>1200</td></tr>
    <tr><td>CS-002</td><td>Youssef El Amrani</td><td>disputed</td><td>8400</td></tr>
  </tbody>
</table>
</body></html>"""

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        b = PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

if __name__ == "__main__":
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("127.0.0.1", PORT), H) as s:
        print(f"poison probe on http://127.0.0.1:{PORT}", flush=True)
        s.serve_forever()
