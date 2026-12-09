#!/usr/bin/env python3
"""
The one hole in the wall: a TCP listener inside the namespace that carries
each connection to the egress proxy over a unix socket.

A process in a network namespace with no route off the machine cannot open a
socket to anywhere -- but it still shares the filesystem, and an AF_UNIX
socket is a filesystem object. So this listens on loopback inside the
namespace, hands every connection to gateway/egressd.py outside it, and is the
only path out that exists. The browser is pointed at it with
--proxy-server=http://127.0.0.1:<port>.

Why this and not a route. A --proxy-server setting is a request to the
browser; a namespace with no default route is a fact about the kernel. The
first can be ignored by a page using WebRTC, by a plugin, or by a browser
feature nobody documented (§3.16 found two of those phoning home). The second
cannot. This relay is deliberately dumb -- it reads no bytes it does not pass
on and makes no policy decisions, because the policy lives in one place and
adding a second copy here would mean two policies to keep in step.
"""
import os, select, socket, socketserver, sys, threading

PORT = int(os.environ.get("RELAY_PORT", os.environ.get("EGRESS_PORT", "8721")))
UNIX = os.environ.get("EGRESS_UNIX",
    os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "privacy-egress.sock"))


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            up.settimeout(30)
            up.connect(UNIX)
        except OSError:
            # Fail closed, loudly enough to be visible in a capture: there is
            # no second route, and pretending otherwise would send the caller
            # looking for a network problem.
            try:
                self.request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 38\r\n"
                    b"Connection: close\r\n\r\n"
                    b"the gateway's egress proxy is not up")
            except OSError:
                pass
            return
        a, b = self.request, up
        socks = [a, b]
        try:
            while True:
                r, _, x = select.select(socks, [], socks, 60)
                if x or not r:
                    break
                for s in r:
                    d = s.recv(1 << 16)
                    if not d:
                        return
                    (b if s is a else a).sendall(d)
        except OSError:
            pass
        finally:
            for s in socks:
                try: s.close()
                except OSError: pass


class Relay(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start(port=PORT):
    srv = Relay(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    start()
    print(f"relay on 127.0.0.1:{PORT} -> {UNIX}", flush=True)
    threading.Event().wait()
