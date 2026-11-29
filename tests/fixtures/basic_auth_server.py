#!/usr/bin/env python3
"""HTTP Basic-auth fixture for the rnikto auth plugin end-to-end test.

Usage: python3 basic_auth_server.py <port>

GET / answers 401 with `WWW-Authenticate: Basic realm="e2e"` until the exact
credentials user:pass arrive. Every other path is a plain 404 so the auth
plugin's realm probes produce a single challenge.
"""

import base64
import hmac
import http.server
import sys

REALM = "e2e"
USER = b"user"
PASSWORD = b"pass"
EXPECTED = USER + b":" + PASSWORD


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path != "/":
            self.send_error(404, "Not Found")
            return

        authenticated = False
        header = self.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                decoded = base64.b64decode(header[6:].strip(), validate=True)
            except (ValueError, TypeError):
                decoded = b""
            authenticated = hmac.compare_digest(decoded, EXPECTED)

        if not authenticated:
            body = b"authentication required"
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="%s"' % REALM)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = b"authenticated as user"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: basic_auth_server.py <port>")
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", int(sys.argv[1])), Handler
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
