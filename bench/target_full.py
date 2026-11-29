#!/usr/bin/env python3
"""Kitchen-sink target: triggers as many Nikto checks as possible without
requiring a CGI directory (which would add ~11k tests to both scanners)."""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FAKE_ICON = b"\x00\x00\x01\x00rnikto-favicon-test"

HITS = {
    "/": (200, b"<html><head><title>Front</title><link rel=\"icon\" href=\"/favicon.ico\"></head>"
               b"<body>served by Apache</body></html>"),
    "/index.php": (200, b"<html>index php variant</html>"),
    "/index.html": (200, b"<html>index html variant with different bytes</html>"),
    "/index.htm": (200, b"<html>a third index</html>"),
    "/icons/": (200, b"<html><title>Index of /icons</title><body><a href=\"a.png\">a.png</a></body></html>"),
    "/robots.txt": (200, b"User-agent: *\nDisallow: /admin\nDisallow: /secret.txt\n"),
    "/admin": (200, b"<html>admin panel</html>"),
    "/secret.txt": (200, b"top secret"),
    "/favicon.ico": (200, FAKE_ICON),
    "/phpinfo.php": (200, b"<html><title>phpinfo()</title>PHP Version 7.4.3</html>"),
    "/crossdomain.xml": (200, b"<cross-domain-policy><allow-access-from domain=\"*\"/></cross-domain-policy>"),
    "/web.config": (200, b"<configuration><system.webServer/></configuration>"),
    "/test.php": (200, b"<html>test page</html>"),
    "/.env": (200, b"DB_PASSWORD=hunter2\n"),
    "/server-status": (200, b"<html>Server Version: Apache/2.4.49</html>"),
}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Apache/2.4.49"
    sys_version = "(Unix) OpenSSL/1.1.1"

    def _send(self, code, body, ctype="text/html", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("X-Backend-Debug", "trace-42")
        self.send_header("X-Clacks-Overhead", "GNU Terry Pratchett")
        self.send_header("Link", '<https://example.com>; rel="preconnect"')
        self.send_header("Alt-Svc", 'h3=":443"; ma=86400')
        self.send_header("Set-Cookie", "PHPSESSID=abc123; path=/")
        self.send_header("Set-Cookie", "backend=10.0.0.5; path=/")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        ua = self.headers.get("User-Agent", "")
        if "93e4r0-cve-2014-6271" in ua:
            self._send(200, b"93e4r0-cve-2014-6271: true\n")
            return
        code, body = HITS.get(path, (404, b"<html>404</html>"))
        self._send(code, body, "text/plain" if path.endswith(".txt") or path.endswith(".env") else "text/html")

    def do_OPTIONS(self):
        self._send(200, b"", extra={"Allow": "GET, POST, PUT, DELETE, OPTIONS, TRACE, PROPFIND",
                                    "Public": "GET, OPTIONS"})

    def do_TRACE(self):
        echoed = "".join(f"{k}: {v}\n" for k, v in self.headers.items()).encode()
        self._send(200, echoed)

    def do_POST(self):
        self.do_GET()

    def log_message(self, *_a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
