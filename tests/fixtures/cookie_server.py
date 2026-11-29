#!/usr/bin/env python3
"""Cookie/session fixture for the rnikto cookie end-to-end test.

Usage: python3 cookie_server.py <port>

GET / sets a session cookie (deliberately without HttpOnly or Secure, so the
scanner's cookie checks have something to report). GET /admin is only served
when that cookie is sent, which lets the test prove that `--cookies` and a
cookie-less scan really differ.
"""

import http.server
import sys

COOKIE_NAME = "session"
COOKIE_VALUE = "e2e-session"
COOKIE_PAIR = COOKIE_NAME + "=" + COOKIE_VALUE


def has_session(header):
    for part in header.split(";"):
        name, _, value = part.strip().partition("=")
        if name.strip() == COOKIE_NAME and value.strip() == COOKIE_VALUE:
            return True
    return False


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def send_body(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            body = b"<html><title>cookie fixture</title>root</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", COOKIE_PAIR + "; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/admin":
            if has_session(self.headers.get("Cookie", "")):
                self.send_body(200, b"<html><title>admin</title>admin area</html>")
            else:
                self.send_body(403, b"forbidden")
            return

        self.send_error(404, "Not Found")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: cookie_server.py <port>")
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
