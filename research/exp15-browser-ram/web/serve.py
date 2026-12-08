#!/usr/bin/env python3
"""Serve the benchmark page with the headers browsers require for WebAssembly threads.

Threads need SharedArrayBuffer, which browsers enable only on a cross-origin-isolated page
(Cross-Origin-Opener-Policy: same-origin, Cross-Origin-Embedder-Policy: require-corp) in a
secure context: https://, or http://localhost / http://127.0.0.1 on the same machine.

    python3 -I serve.py                       # http://localhost:8015 (this machine only)
    python3 -I serve.py --bind 0.0.0.0 --tls cert.pem key.pem   # https on the LAN

Without isolation the page still runs, single-threaded. With `--reports DIR`, the page's
"Send results to server" button (and `?report=1` after an automatic run) saves the results as
a JSON file in DIR on this computer.
"""

import argparse
import datetime
import functools
import http.server
import json
import os
import ssl

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_REPORT = 64 << 20


class Handler(http.server.SimpleHTTPRequestHandler):
    reports = None
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".wasm": "application/wasm",
        ".js": "text/javascript",
        ".json": "application/json",
    }

    def end_headers(self):
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_POST(self):
        if self.path != "/report" or not self.reports:
            self.send_error(404)
            return
        n = int(self.headers.get("Content-Length", 0))
        if not 0 < n <= MAX_REPORT:
            self.send_error(413)
            return
        try:
            data = json.loads(self.rfile.read(n))
        except ValueError:
            data = None
        if not isinstance(data, dict) or data.get("page") != "exp15" or not isinstance(data.get("results"), list):
            self.send_error(400)
            return
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        path = os.path.join(self.reports, f"browser-{stamp}.json")
        with open(path, "x") as f:
            json.dump(data, f, indent=1)
        body = os.path.basename(path).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8015)
    ap.add_argument("--bind", default="127.0.0.1", help="0.0.0.0 to reach it from other devices")
    ap.add_argument("--tls", nargs=2, metavar=("CERT", "KEY"), help="serve https with this certificate")
    ap.add_argument("--reports", metavar="DIR", help="accept results the page sends, saving them in DIR")
    a = ap.parse_args()
    if a.reports:
        os.makedirs(a.reports, exist_ok=True)
        Handler.reports = os.path.abspath(a.reports)
    server = http.server.ThreadingHTTPServer((a.bind, a.port), functools.partial(Handler, directory=HERE))
    scheme = "http"
    if a.tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.tls[0], a.tls[1])
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    host = "localhost" if a.bind in ("127.0.0.1", "0.0.0.0") else a.bind
    print(f"serving {HERE} at {scheme}://{host}:{a.port}/ (Ctrl-C to stop)")
    server.serve_forever()


if __name__ == "__main__":
    main()
