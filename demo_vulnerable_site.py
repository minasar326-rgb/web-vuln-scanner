#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Deliberately vulnerable training site for WebVuln Scanner.
موقع تدريبي مليء بالثغرات عمدًا لاختبار الماسح عليه.

Run:  python3 demo_vulnerable_site.py [port]     (default 8080)
Then: python3 webvuln.py scan http://127.0.0.1:8080 --yes

DO NOT expose this to the internet. Localhost training only.
"""
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

HTML = b"""<!DOCTYPE html><html><head><title>VulnTrain</title>
<meta name="generator" content="WordPress 5.0.22"></head>
<body><h1>VulnTrain - deliberately vulnerable training app</h1>
<img src="http://127.0.0.1:8080/logo.png">
<form action="/search" method="get"><input name="q" type="text"><input type="submit" value="Search"></form>
<form action="/item" method="get"><input name="id" type="text"><input type="submit" value="Lookup"></form>
<form action="/comment" method="post"><input name="name" type="text"><textarea name="body"></textarea><input type="submit" value="Post"></form>
<p><a href="/item?id=1">Item 1</a> <a href="/go?next=/">Home</a></p>
<p>For local scanner testing only.</p></body></html>"""


class H(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.15"
    sys_version = "(CentOS)"

    def _bad_headers(self, code=200, ctype="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        # deliberately NO security headers, plus leaky ones
        self.send_header("X-Powered-By", "PHP/5.6.40")
        self.send_header("X-AspNet-Version", "4.0.30319")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Credentials", "true")

    def _cookies(self):
        self.send_header("Set-Cookie", "sessionid=abc123def456ghi789; Path=/")
        self.send_header("Set-Cookie", "prefs=theme-dark; Path=/; Secure")

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/":
            self._bad_headers()
            self._cookies()
            self.send_header("Content-Length", str(len(HTML)))
            self.end_headers()
            self.wfile.write(HTML)
        elif p == "/.git/HEAD":
            body = b"ref: refs/heads/master"
            self._bad_headers(200, "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif p == "/.env":
            body = b"DB_HOST=127.0.0.1\nDB_USER=root\nDB_PASSWORD=supersecret123\nAPI_KEY=sk-live-demo-key\n"
            self._bad_headers(200, "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif p == "/server-status":
            body = b"<h1>Apache Server Status</h1><p>Server uptime: 10 days</p>"
            self._bad_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif p == "/robots.txt":
            body = b"User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n"
            self._bad_headers(200, "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif p == "/search":
            # reflected XSS: echoes ?q= with no encoding
            from urllib.parse import urlparse, parse_qs
            q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
            body = ("<h1>Results for " + q + "</h1>").encode("utf-8", "replace")
            self._bad_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif p == "/item":
            # error-based SQLi: a quote triggers a raw MySQL error
            from urllib.parse import urlparse, parse_qs
            iid = parse_qs(urlparse(self.path).query).get("id", ["1"])[0]
            if "'" in iid or '"' in iid or ")" in iid:
                body = (b"<b>Warning</b>: mysql_fetch_assoc(): supplied argument is not a valid MySQL result "
                        b"resource in /var/www/item.php on line 42<br>You have an error in your SQL syntax; "
                        b"check the manual that corresponds to your MySQL server version")
            else:
                body = b"<h1>Item #1</h1><p>Widget</p>"
            self._bad_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif p == "/go":
            # open redirect: bounces to any ?next= value
            from urllib.parse import urlparse, parse_qs
            nxt = parse_qs(urlparse(self.path).query).get("next", ["/"])[0]
            self._bad_headers(302)
            self.send_header("Location", nxt)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif p == "/backup.zip":
            body = b"PK\x03\x04" + b"\x00" * 900
            self._bad_headers(200, "application/zip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif p == "/admin":
            body = b"<h1>Admin login</h1><form method=post><input name=password type=password></form>"
            self._bad_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self._bad_headers(404)
            self.send_header("Content-Length", "9")
            self.end_headers()
            self.wfile.write(b"not found")

    def do_OPTIONS(self):
        self._bad_headers(200)
        self.send_header("Allow", "GET, POST, OPTIONS, PUT, DELETE, TRACE")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_TRACE(self):
        body = b"TRACE / HTTP/1.1\r\n"
        self._bad_headers(200, "message/http")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    print("VulnTrain running on http://127.0.0.1:%d (Ctrl+C to stop)" % port)
    HTTPServer(("127.0.0.1", port), H).serve_forever()
