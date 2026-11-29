#!/usr/bin/env python3
"""HTTP Digest-auth fixture for the rnikto auth plugin end-to-end test.

Usage: python3 digest_auth_server.py <port>

GET / answers 401 with a fixed-realm, fixed-nonce RFC 2617 challenge
(qop=auth, MD5) until a correct `Authorization: Digest ...` response arrives.
Every other path is a plain 404.
"""

import hashlib
import hmac
import http.server
import sys

REALM = "e2e"
NONCE = "e2e-fixed-nonce-0123456789abcdef"
OPAQUE = "e2e-opaque"
USER = "user"
PASSWORD = "pass"


def md5_hex(value):
    return hashlib.md5(value.encode("utf-8")).hexdigest()


def parse_params(value):
    """Parse the comma-separated key=value list of a Digest header."""
    params = {}
    i = 0
    length = len(value)
    while i < length:
        while i < length and value[i] in ", \t":
            i += 1
        start = i
        while i < length and value[i] not in "=,":
            i += 1
        if i >= length or value[i] != "=":
            break
        key = value[start:i].strip().lower()
        i += 1
        if i < length and value[i] == '"':
            i += 1
            out = []
            while i < length and value[i] != '"':
                if value[i] == "\\" and i + 1 < length:
                    i += 1
                out.append(value[i])
                i += 1
            i += 1
            params[key] = "".join(out)
        else:
            start = i
            while i < length and value[i] != ",":
                i += 1
            params[key] = value[start:i].strip()
    return params


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def challenge(self):
        body = b"authentication required"
        self.send_response(401)
        self.send_header(
            "WWW-Authenticate",
            'Digest realm="%s", qop="auth", nonce="%s", opaque="%s", algorithm=MD5'
            % (REALM, NONCE, OPAQUE),
        )
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        header = self.headers.get("Authorization", "")
        if not header.startswith("Digest "):
            return False
        params = parse_params(header[7:])
        uri = params.get("uri", "")
        if (
            params.get("username") != USER
            or params.get("realm") != REALM
            or params.get("nonce") != NONCE
            or params.get("qop") != "auth"
            or uri != self.path.split("?", 1)[0]
        ):
            return False
        ha1 = md5_hex("%s:%s:%s" % (USER, REALM, PASSWORD))
        ha2 = md5_hex("GET:%s" % uri)
        expected = md5_hex(
            "%s:%s:%s:%s:%s:%s"
            % (
                ha1,
                NONCE,
                params.get("nc", ""),
                params.get("cnonce", ""),
                params.get("qop", ""),
                ha2,
            )
        )
        return hmac.compare_digest(params.get("response", ""), expected)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path != "/":
            self.send_error(404, "Not Found")
            return
        if not self.authorized():
            self.challenge()
            return

        body = b"authenticated with digest"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: digest_auth_server.py <port>")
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
