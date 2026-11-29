#!/usr/bin/env python3
"""HTTPS fixture for the rnikto ssl plugin end-to-end test.

Usage: python3 tls_server.py <port>

Serves a plain 200 page over TLS using the checked-in self-signed
tls_server.pem / tls_key.pem pair (CN=localhost, SAN DNS:localhost). The
certificate deliberately does not cover 127.0.0.1, so scanning the literal
address must report the hostname-mismatch finding.
"""

import http.server
import os
import ssl
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        body = b"<html><title>tls fixture</title>ok</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TLSServer(http.server.ThreadingHTTPServer):
    def __init__(self, address, handler, context):
        self.context = context
        super().__init__(address, handler)

    def get_request(self):
        sock, address = self.socket.accept()
        try:
            return self.context.wrap_socket(sock, server_side=True), address
        except OSError:
            # Readiness probes connect and disconnect before the handshake;
            # that is not a server error.
            try:
                sock.close()
            except OSError:
                pass
            raise


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: tls_server.py <port>")
    port = int(sys.argv[1])

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        os.path.join(HERE, "tls_server.pem"),
        os.path.join(HERE, "tls_key.pem"),
    )

    server = TLSServer(("127.0.0.1", port), Handler, context)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
