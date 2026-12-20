#!/usr/bin/env python3
"""A stand-in for the hosted page's last step, for the device tests: GET
/redirect?to=<uri> answers 302 to <uri>, as the hosted page sends the browser
back to the app's redirect URI. The emulator reaches it at 10.0.2.2."""
import http.server
import sys
from urllib.parse import parse_qs, urlparse


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        to = parse_qs(urlparse(self.path).query).get("to", [None])[0]
        if urlparse(self.path).path != "/redirect" or not to:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(302)
        self.send_header("Location", to)
        self.end_headers()

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 8765), Handler).serve_forever()
