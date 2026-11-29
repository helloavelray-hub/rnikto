#!/usr/bin/env python3
"""Target that answers 200 to every path (soft-404) to exercise rnikto's
is_404 suppression. Real hits are only distinguishable by body content."""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SOFT_404 = b"<html><head><title>Page not found</title></head><body>Sorry, nothing here.</body></html>"

HITS = {
    "/": (200, b"<html><title>Front page</title><body>hello</body></html>"),
    "/phpinfo.php": (200, b"<html><title>phpinfo()</title>PHP Version 7.4.3</html>"),
    "/crossdomain.xml": (200, b"<?xml version=\"1.0\"?><cross-domain-policy><allow-access-from domain=\"*\"/></cross-domain-policy>"),
}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Apache/2.4.49"
    sys_version = "(Unix) OpenSSL/1.1.1"

    def _common(self):
        code, body = HITS.get(self.path.split("?")[0], (200, SOFT_404))
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if body is SOFT_404:
            self.send_header("X-Soft-404", "yes")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = _common

    def log_message(self, *_a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
