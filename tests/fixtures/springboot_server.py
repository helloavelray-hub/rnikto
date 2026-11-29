#!/usr/bin/env python3
"""Spring Boot Actuator fixture for the rnikto springboot plugin e2e test.

Usage: python3 springboot_server.py <port>

The responses carry exactly the fields `src/extra.rs` looks at:
  /actuator        -> `_links` object with same-host hrefs    (750001)
  /actuator/health -> {"status": "UP"}                        (750002)
  /actuator/info   -> {"build": {"version": ...}}             (750003)
  /actuator/env    -> non-empty JSON object                    (750004)

Everything else is a 404, so the plugin's other probes stay quiet.
"""

import http.server
import json
import sys

PORT = 0


def actuator_links():
    base = "http://127.0.0.1:%d" % PORT
    return {
        "_links": {
            "self": {"href": base + "/actuator"},
            "health": {"href": base + "/actuator/health"},
            "env": {"href": base + "/actuator/env"},
        }
    }


def routes():
    return {
        "/actuator": actuator_links(),
        "/actuator/health": {"status": "UP"},
        "/actuator/info": {"build": {"version": "3.2.1"}},
        "/actuator/env": {
            "activeProfiles": ["e2e"],
            "propertySources": [
                {
                    "name": "e2e-fixture",
                    "properties": {"fixture.value": {"value": "present"}},
                }
            ],
        },
    }


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        payload = routes().get(path)
        if payload is None:
            self.send_error(404, "Not Found")
            return

        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    global PORT
    if len(sys.argv) != 2:
        raise SystemExit("usage: springboot_server.py <port>")
    PORT = int(sys.argv[1])
    server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
