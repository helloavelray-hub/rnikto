#!/usr/bin/env python3
"""Local target used for the rnikto/Nikto comparison benchmark."""
import sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LATENCY = float(sys.argv[2]) if len(sys.argv) > 2 else 0.0

HITS = {
    "/": (200, b"<html><title>It works!</title><body>Apache2 default page</body></html>"),
    "/admin/": (200, b"<html><title>Admin login</title><form action=login.php>admin</form></html>"),
    "/phpinfo.php": (200, b"<html><title>phpinfo()</title>PHP Version 7.4.3</html>"),
    "/.git/config": (200, b"[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@example.com:app.git\n"),
    "/.env": (200, b"APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n"),
    "/server-status": (200, b"<html><head><title>Apache Server Status</title></head><body>Server Version: Apache/2.4.49</body></html>"),
    "/robots.txt": (200, b"User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n"),
    "/backup.zip": (200, b"PK\x03\x04fakezip"),
    "/wp-login.php": (200, b"<html><title>WordPress &rsaquo; Log In</title><meta name=\"generator\" content=\"WordPress 5.8.1\" /></html>"),
    "/test.php": (200, b"<html><body>hello from test.php</body></html>"),
    "/cgi-bin/test.cgi": (200, b"Content-type: text/html\n\ncgi ok"),
    "/.htaccess": (200, b"Options +Indexes\n"),
    "/web.config": (200, b"<?xml version=\"1.0\"?><configuration><system.webServer/></configuration>"),
    "/crossdomain.xml": (200, b"<?xml version=\"1.0\"?><cross-domain-policy><allow-access-from domain=\"*\"/></cross-domain-policy>"),
}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Apache/2.4.49"
    sys_version = "(Unix) OpenSSL/1.1.1"

    def _common(self):
        if LATENCY:
            time.sleep(LATENCY)
        code, body = HITS.get(self.path.split("?")[0], (404, b"<html><title>404 Not Found</title></html>"))
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = _common

    def log_message(self, *_a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1])
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
