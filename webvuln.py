#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WebVuln Scanner - Web Vulnerability Scanner
ماسح ثغرات الويب | Checks security headers, HTTPS/TLS config, cookie security,
information disclosure and common misconfigurations.

LEGAL: Only scan websites you own or have explicit written permission to test.
قانونيًا: افحص فقط المواقع التي تملكها أو لديك إذن كتابي صريح باختبارها.

Zero dependencies - Python 3.8+ standard library only.
Works on Kali Linux, any Linux, Windows and macOS.
"""
import argparse
import datetime
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import sys

for _s in (sys.stdout, sys.stderr):  # Windows consoles: never crash on Arabic/emoji
    try:
        _s.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    except Exception:
        pass
import threading
import time
import urllib.parse

VERSION = "1.2.0"
UA = "WebVulnScanner/%s (authorized security testing only)" % VERSION
TIMEOUT = 10
MAX_BODY = 512 * 1024

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة",
          "low": "منخفضة", "info": "معلومة", "pass": "سليم"}
SEV_EN = {"critical": "Critical", "high": "High", "medium": "Medium",
          "low": "Low", "info": "Info", "pass": "Pass"}
SEV_SCORE = {"critical": 25, "high": 12, "medium": 6, "low": 2, "info": 0}

SESSION_HINTS = ("session", "sess", "sid", "phpsessid", "jsessionid",
                 "aspsession", "asp.net_sessionid", "auth", "token", "jwt",
                 "connect.sid", "laravel_session", "csrftoken")

LEGAL_AR = ("تنبيه قانوني: هذه الأداة مخصصة لفحص المواقع التي تملكها أو لديك "
            "إذن كتابي صريح باختبارها فقط. الفحص بدون إذن جريمة يعاقب عليها القانون.")
LEGAL_EN = ("LEGAL NOTICE: Only scan websites you own or have explicit written "
            "permission to test. Unauthorized scanning is a crime.")


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def is_local_host(host):
    if not host:
        return True
    h = host.lower()
    if h in ("localhost",) or h.endswith(".local") or h.endswith(".internal"):
        return True
    try:
        parts = [int(p) for p in h.split(".")]
        if len(parts) == 4:
            a, b = parts[0], parts[1]
            if a in (10, 127) or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31) or (a == 169 and b == 254):
                return True
    except ValueError:
        pass
    if h.startswith("[") or ":" in h:
        return True
    return False


class HTTPResponse(object):
    def __init__(self):
        self.status = 0
        self.reason = ""
        self.headers = []          # list of (name, value), preserves duplicates
        self.body = b""
        self.error = None
        self.url = None
        self.tls = None            # dict for https connections

    def header(self, name):
        n = name.lower()
        for k, v in self.headers:
            if k.lower() == n:
                return v
        return None

    def headers_all(self, name):
        n = name.lower()
        return [v for k, v in self.headers if k.lower() == n]


def _conn_for(parsed, tls_info_out):
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
    return conn, host, port


def fetch(url, method="GET", extra_headers=None, capture_tls=False, max_redirects=0):
    """Fetch a URL (no redirect following unless max_redirects>0 handled by caller)."""
    resp = HTTPResponse()
    resp.url = url
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        resp.error = "invalid-url"
        return resp
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    headers = {"User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "identity",
               "Connection": "close"}
    if extra_headers:
        headers.update(extra_headers)
    try:
        conn, host, port = _conn_for(parsed, None)
        conn.request(method, path, headers=headers)
        r = conn.getresponse()
        resp.status = r.status
        resp.reason = r.reason
        resp.headers = r.getheaders()
        if method != "HEAD":
            resp.body = r.read(MAX_BODY)
        if capture_tls and parsed.scheme == "https":
            sock = getattr(conn, "sock", None)
            resp.tls = extract_tls_info(host, port)
        conn.close()
    except ssl.SSLCertVerificationError as e:
        resp.error = "cert-verify: %s" % e
    except ssl.SSLError as e:
        resp.error = "ssl: %s" % e
    except (socket.timeout, TimeoutError):
        resp.error = "timeout"
    except (ConnectionRefusedError, ConnectionResetError) as e:
        resp.error = "connection: %s" % type(e).__name__
    except socket.gaierror:
        resp.error = "dns-failure"
    except Exception as e:
        resp.error = "%s: %s" % (type(e).__name__, e)
    return resp


def extract_tls_info(host, port):
    """Return dict with version, cipher, cert details for an https host."""
    info = {"version": None, "cipher": None, "cert": None, "error": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                info["version"] = ss.version()
                c = ss.cipher()
                info["cipher"] = {"name": c[0], "protocol": c[1], "bits": c[2]} if c else None
                cert = ss.getpeercert()
                if cert:
                    not_after = cert.get("notAfter")
                    days_left = None
                    expiry_iso = None
                    if not_after:
                        exp_ts = ssl.cert_time_to_seconds(not_after)
                        days_left = int((exp_ts - time.time()) // 86400)
                        expiry_iso = datetime.datetime.fromtimestamp(
                            exp_ts, datetime.timezone.utc).isoformat()
                    issuer = dict(x[0] for x in cert.get("issuer", []))
                    subject = dict(x[0] for x in cert.get("subject", []))
                    info["cert"] = {
                        "subject_cn": subject.get("commonName", ""),
                        "issuer_org": issuer.get("organizationName", ""),
                        "issuer_cn": issuer.get("commonName", ""),
                        "expires": expiry_iso,
                        "days_left": days_left,
                        "san_count": len(cert.get("subjectAltName", [])),
                    }
    except Exception as e:
        info["error"] = "%s: %s" % (type(e).__name__, e)
    return info


def tls_protocol_accepted(host, port, min_v, max_v):
    """Return True if the server accepts a connection restricted to [min_v,max_v],
    False if refused, None if the local Python cannot restrict to that version."""
    import warnings
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = min_v
            ctx.maximum_version = max_v
    except (ValueError, AttributeError):
        return None
    try:
        with socket.create_connection((host, port), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                return ss.version()
    except Exception:
        return False


def parse_set_cookie(raw):
    """Parse one Set-Cookie header value into a dict."""
    parts = raw.split(";")
    cookie = {"name": "", "value": "", "secure": False, "httponly": False,
              "samesite": None, "path": None, "domain": None, "expires": None,
              "max_age": None, "raw": raw}
    if not parts:
        return cookie
    first = parts[0].strip()
    if "=" in first:
        cookie["name"], cookie["value"] = first.split("=", 1)
        cookie["name"] = cookie["name"].strip()
        val = cookie["value"].strip()
        cookie["value"] = (val[:6] + "...") if len(val) > 9 else "(set)"
    for attr in parts[1:]:
        attr = attr.strip()
        low = attr.lower()
        if low == "secure":
            cookie["secure"] = True
        elif low == "httponly":
            cookie["httponly"] = True
        elif low.startswith("samesite="):
            cookie["samesite"] = attr.split("=", 1)[1].strip()
        elif low.startswith("path="):
            cookie["path"] = attr.split("=", 1)[1].strip()
        elif low.startswith("domain="):
            cookie["domain"] = attr.split("=", 1)[1].strip()
        elif low.startswith("expires="):
            cookie["expires"] = attr.split("=", 1)[1].strip()
        elif low.startswith("max-age="):
            cookie["max_age"] = attr.split("=", 1)[1].strip()
    return cookie


def finding(cat, sev, title_ar, title_en, desc_ar, desc_en, fix_ar, fix_en,
            evidence="", repro_ar="", repro_en=""):
    return {"cat": cat, "sev": sev, "title_ar": title_ar, "title_en": title_en,
            "desc_ar": desc_ar, "desc_en": desc_en, "fix_ar": fix_ar,
            "fix_en": fix_en, "evidence": evidence,
            "repro_ar": repro_ar, "repro_en": repro_en}


HEADER_CHECKS = [
    # (header, severity, title_ar, title_en, desc_ar, desc_en, fix_ar, fix_en)
    ("strict-transport-security", "high",
     "مفقود: HSTS (Strict-Transport-Security)",
     "Missing HSTS (Strict-Transport-Security)",
     "بدون HSTS يمكن للمهاجم إجبار المتصفح على الاتصال عبر HTTP غير المشفر وهجوم تجريد SSL.",
     "Without HSTS an attacker can force the browser onto plain HTTP (SSL stripping).",
     "أضف الهيدر: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
     "Add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"),
    ("content-security-policy", "high",
     "مفقود: سياسة أمن المحتوى (CSP)",
     "Missing Content-Security-Policy (CSP)",
     "بدون CSP لا يوجد خط دفاع قوي ضد هجمات XSS وحقن المحتوى الخارجي.",
     "Without CSP there is no strong defense layer against XSS and content injection.",
     "ابدأ بسياسة مقيدة مثل: Content-Security-Policy: default-src 'self' ثم وسّعها بحذر.",
     "Start with a restrictive policy such as: Content-Security-Policy: default-src 'self' then widen carefully."),
    ("x-frame-options", "medium",
     "مفقود: X-Frame-Options (حماية من Clickjacking)",
     "Missing X-Frame-Options (clickjacking protection)",
     "يمكن تحميل الصفحة داخل iframe في موقع خبيث وخداع المستخدم للضغط على عناصر مخفية.",
     "The page can be framed by a malicious site to trick users into hidden clicks.",
     "أضف: X-Frame-Options: DENY أو SAMEORIGIN، أو استخدم frame-ancestors داخل CSP.",
     "Add: X-Frame-Options: DENY or SAMEORIGIN, or use frame-ancestors inside CSP."),
    ("x-content-type-options", "medium",
     "مفقود: X-Content-Type-Options",
     "Missing X-Content-Type-Options",
     "بدون nosniff قد يخمن المتصفح نوع الملف وينفّذ محتوى مرفوع كأنه سكربت.",
     "Without nosniff the browser may MIME-sniff uploaded content into executable script.",
     "أضف: X-Content-Type-Options: nosniff",
     "Add: X-Content-Type-Options: nosniff"),
    ("referrer-policy", "low",
     "مفقود: Referrer-Policy",
     "Missing Referrer-Policy",
     "قد تتسرب روابط كاملة (قد تحتوي رموز جلسات أو بيانات) إلى مواقع خارجية عبر الـ Referer.",
     "Full URLs (possibly containing tokens) may leak to third-party sites via the Referer header.",
     "أضف: Referrer-Policy: strict-origin-when-cross-origin",
     "Add: Referrer-Policy: strict-origin-when-cross-origin"),
    ("permissions-policy", "low",
     "مفقود: Permissions-Policy",
     "Missing Permissions-Policy",
     "لا يوجد تحكم في وصول الصفحة للكاميرا والمايكروفون والموقع والميزات الحساسة.",
     "No control over the page's access to camera, microphone, location and sensitive features.",
     "أضف سياسة مثل: Permissions-Policy: camera=(), microphone=(), geolocation=()",
     "Add a policy such as: Permissions-Policy: camera=(), microphone=(), geolocation=()"),
]

DISCLOSURE_HEADERS = ["server", "x-powered-by", "x-aspnet-version",
                      "x-aspnetmvc-version", "x-generator", "x-drupal-cache",
                      "x-backend-server", "via"]

PROBE_PATHS = [
    ("/.git/HEAD", "critical", lambda st, b: st == 200 and b"ref:" in b[:200],
     "مستودع Git مكشوف علنًا (/.git)",
     "Exposed Git repository (/.git)",
     "مجلد .git متاح من الويب؛ يمكن تنزيل كامل الكود المصدري وتاريخه وأسراره.",
     "The .git directory is web-accessible; the full source code, history and secrets can be downloaded.",
     "امنع الوصول لمجلد .git من إعدادات السيرفر، واحذفه من بيئة الإنتاج إن أمكن.",
     "Block access to .git at the server level, and remove it from production if possible."),
    ("/.env", "critical", lambda st, b: st == 200 and (b"=" in b) and len(b) < 100000,
     "ملف بيئة .env مكشوف علنًا",
     "Exposed .env environment file",
     "ملف .env عادة يحتوي كلمات مرور قواعد البيانات ومفاتيح API؛ متاح للتحميل الآن.",
     "A .env file usually holds DB passwords and API keys; it is downloadable right now.",
     "انقل .env خارج مجلد الويب واحظر الوصول إليه، وغيّر كل الأسرار الموجودة فيه فورًا.",
     "Move .env outside the web root, block access to it, and rotate every secret inside it immediately."),
    ("/server-status", "high", lambda st, b: st == 200 and (b"Apache" in b or b"Server Status" in b),
     "صفحة حالة السيرفر مكشوفة (/server-status)",
     "Exposed server status page (/server-status)",
     "تكشف تفاصيل داخلية: الطلبات الحالية، الروابط، استهلاك الموارد، وعناوين الزوار.",
     "Reveals internals: live requests, URLs, resource usage and visitor addresses.",
     "قيد الوصول إلى localhost أو احذف mod_status من الإنتاج.",
     "Restrict it to localhost or disable mod_status in production."),
    ("/phpinfo.php", "high", lambda st, b: st == 200 and b"phpinfo" in b.lower(),
     "صفحة phpinfo مكشوفة",
     "Exposed phpinfo() page",
     "تكشف إصدار PHP والمسارات الداخلية والوحدات ومتغيرات البيئة — كنز معلومات للمهاجم.",
     "Reveals the PHP version, internal paths, modules and environment variables.",
     "احذف الملف فورًا من بيئة الإنتاج.",
     "Delete the file from production immediately."),
    ("/robots.txt", "info", lambda st, b: st == 200 and b"disallow" in b.lower(),
     "ملف robots.txt موجود (معلومة)",
     "robots.txt present (informational)",
     "قد يشير إلى مسارات مخفية حساسة مثل /admin. ليس ثغرة بحد ذاته لكنه يستحق المراجعة.",
     "May point at hidden sensitive paths such as /admin. Not a flaw by itself but worth a review.",
     "لا تعتمد على robots.txt لإخفاء صفحات حساسة؛ استخدم مصادقة حقيقية.",
     "Do not rely on robots.txt to hide sensitive pages; use real authentication."),
    ("/crossdomain.xml", "low", lambda st, b: st == 200 and b"cross-domain-policy" in b,
     "ملف crossdomain.xml موجود",
     "crossdomain.xml present",
     "سياسة Flash قديمة قد تسمح بالوصول العابر للنطاقات. تحقق أنها ليست متساهلة.",
     "A legacy Flash policy that may allow cross-domain access. Verify it is not permissive.",
     "احذفه إن لم يكن مطلوبًا، أو قيّده بالنطاقات الضرورية فقط.",
     "Remove it if unneeded, or restrict it to the required domains only."),
    ("/.git/config", "critical", lambda st, b: st == 200 and b"[core]" in b,
     "إعدادات Git مكشوفة (/.git/config)",
     "Exposed Git config (/.git/config)",
     "ملف إعدادات المستودع متاح؛ غالبًا يعني أن كامل الكود المصدري قابل للتنزيل.",
     "The repository config is readable; the full source tree is usually downloadable too.",
     "احظر الوصول لمجلد .git فورًا واحذفه من الإنتاج.",
     "Block .git access immediately and remove it from production."),
    ("/.svn/entries", "high", lambda st, b: st == 200 and len(b) > 0,
     "مستودع SVN مكشوف (/.svn)",
     "Exposed SVN repository (/.svn)",
     "بيانات SVN متاحة من الويب وقد تسرّب الكود المصدري كاملًا.",
     "SVN metadata is web-accessible and can leak the entire source tree.",
     "احظر الوصول لمجلد .svn في إعداد السيرفر.",
     "Block .svn access at the server level."),
    ("/backup.zip", "high", lambda st, b: st == 200 and len(b) > 200,
     "نسخة احتياطية قابلة للتنزيل (/backup.zip)",
     "Downloadable backup archive (/backup.zip)",
     "أرشيف نسخة احتياطية متاح للجميع؛ غالبًا يحتوي الكود وقواعد البيانات والأسرار.",
     "A backup archive is publicly downloadable; it usually holds code, databases and secrets.",
     "احذف ملفات النسخ الاحتياطي من مجلد الويب فورًا وغيّر أي أسرار تسرّبت.",
     "Remove backup files from the web root now and rotate anything they leaked."),
    ("/db.sql", "high", lambda st, b: st == 200 and (b"CREATE TABLE" in b or b"INSERT INTO" in b),
     "تفريغ قاعدة بيانات مكشوف (/db.sql)",
     "Exposed database dump (/db.sql)",
     "ملف SQL كامل متاح للتحميل؛ يحتوي بيانات المستخدمين وكلمات المرور غالبًا.",
     "A full SQL dump is downloadable; it likely holds user data and password hashes.",
     "احذف الملف فورًا، وغيّر كل كلمات المرور، وراجع من وصل إليه.",
     "Delete the file now, rotate credentials, and review who reached it."),
    ("/web.config", "medium", lambda st, b: st == 200 and b"<configuration" in b,
     "ملف web.config مكشوف",
     "Exposed web.config",
     "ملف إعداد IIS قد يحتوي بيانات اتصال قواعد البيانات ومفاتيح التشفير.",
     "An IIS config file that may hold DB connection strings and machine keys.",
     "احظر تنزيل web.config من إعداد IIS.",
     "Block web.config download in IIS settings."),
    ("/phpmyadmin/", "medium", lambda st, b: st == 200 and b"phpmyadmin" in b.lower(),
     "لوحة phpMyAdmin مكشوفة",
     "phpMyAdmin panel exposed",
     "واجهة إدارة قاعدة البيانات متاحة من الويب؛ هدف مباشر لهجمات تخمين كلمات المرور.",
     "The database admin UI is web-facing; a direct target for password guessing.",
     "قيّد الوصول بعنوان IP أو VPN واحمها بمصادقة إضافية.",
     "Restrict it by IP or VPN and add an extra auth layer."),
    ("/admin", "medium", lambda st, b: st == 200 and re.search(b"(login|password|admin|dashboard)", b, re.I) is not None,
     "لوحة إدارة مكشوفة (/admin)",
     "Admin panel exposed (/admin)",
     "صفحة إدارة متاحة علنًا؛ تأكد أنها محمية بمصادقة قوية و MFA.",
     "An admin page is publicly reachable; make sure it sits behind strong auth and MFA.",
     "قيّد الوصول للوحة بالشبكة الداخلية أو قائمة عناوين مسموحة.",
     "Restrict the panel to the internal network or an allowlist."),
    ("/server-info", "medium", lambda st, b: st == 200 and (b"Apache" in b or b"Server Information" in b),
     "صفحة معلومات السيرفر مكشوفة (/server-info)",
     "Exposed server info page (/server-info)",
     "تكشف الوحدات والإعدادات الداخلية للسيرفر.",
     "Reveals server modules and internal configuration.",
     "عطّل mod_info أو قيّده بـ localhost.",
     "Disable mod_info or restrict it to localhost."),
    ("/actuator/env", "high", lambda st, b: st == 200 and (b"propertySources" in b or b"systemProperties" in b),
     "Spring Actuator مكشوف (/actuator/env)",
     "Spring Actuator exposed (/actuator/env)",
     "نقطة actuator/env تكشف متغيرات البيئة وأسرار الإعداد.",
     "The actuator/env endpoint leaks environment variables and config secrets.",
     "عطّل نقاط actuator الحساسة أو احمها بمصادقة.",
     "Disable sensitive actuator endpoints or protect them with auth."),
    ("/swagger.json", "low", lambda st, b: st == 200 and (b"swagger" in b.lower() or b"openapi" in b.lower()),
     "توثيق API مكشوف (swagger)",
     "API documentation exposed (swagger)",
     "خريطة كاملة لنقاط الـ API متاحة للمهاجم لتسهيل الاستطلاع.",
     "A full API map is available, easing attacker reconnaissance.",
     "قيّد الوصول للتوثيق في بيئة الإنتاج.",
     "Restrict API docs in production."),
    ("/metrics", "low", lambda st, b: st == 200 and (b"# HELP" in b or b"# TYPE" in b),
     "نقطة مقاييس مكشوفة (/metrics)",
     "Metrics endpoint exposed (/metrics)",
     "مقاييس Prometheus تكشف تفاصيل تشغيلية داخلية.",
     "Prometheus metrics leak internal operational details.",
     "قيّد /metrics بالشبكة الداخلية.",
     "Restrict /metrics to the internal network."),
    ("/.DS_Store", "low", lambda st, b: st == 200 and b[:4] == b"Bud1",
     "ملف .DS_Store مكشوف",
     "Exposed .DS_Store file",
     "ملف macOS يكشف أسماء الملفات والمجلدات الموجودة في الدليل.",
     "A macOS file that leaks the directory's file and folder names.",
     "احذف الملف واحظر تنزيله من السيرفر.",
     "Delete it and block its download at the server."),
]

# ---------------- injection testing (XSS / SQLi / open redirect) ----------------

XSS_CANARY = "wvs7q'\"><x"  # unique marker with the chars XSS needs
SQLI_PROBES = ("'", '"', "')", '")')
SQLI_ERROR_RES = [
    (re.compile(r"SQL syntax.{0,80}(MySQL|MariaDB)|check the manual that corresponds to your (MySQL|MariaDB)|mysql_fetch|MySqlException|valid MySQL result", re.I | re.S), "MySQL/MariaDB"),
    (re.compile(r"PostgreSQL.{0,40}ERROR|pg_query|pg_exec|PSQLException|unterminated quoted string", re.I), "PostgreSQL"),
    (re.compile(r"SQLite.{0,30}error|sqlite3?\.OperationalError|SQLITE_ERROR|near \".+\": syntax error", re.I), "SQLite"),
    (re.compile(r"\bORA-\d{4,5}\b|Oracle.{0,20}error", re.I), "Oracle"),
    (re.compile(r"Microsoft.{0,40}(ODBC|OLE DB)|Unclosed quotation mark|SqlException|\[SQL Server\]", re.I), "MSSQL"),
    (re.compile(r"SQLSTATE\[\w+\]|syntax error at or near", re.I), "SQL (generic)"),
]
OPEN_REDIRECT_PARAMS = ("url", "next", "redirect", "redirect_uri", "return",
                        "return_url", "returnurl", "dest", "destination",
                        "redir", "target", "rurl", "continue", "goto", "to")
CSRF_NAMES = ("csrf", "_csrf", "csrftoken", "csrf_token", "_token", "token",
              "authenticity_token", "__requestverificationtoken", "nonce", "_wpnonce")
MAX_INJECTION_POINTS = 8


class FormParser(object):
    """Extract forms and their inputs from an HTML page (stdlib html.parser)."""

    def __init__(self):
        from html.parser import HTMLParser

        class _P(HTMLParser):
            def __init__(self):
                HTMLParser.__init__(self)
                self.forms = []
                self._cur = None

            def handle_starttag(self, tag, attrs):
                a = dict(attrs)
                if tag == "form":
                    self._cur = {"action": a.get("action", ""),
                                 "method": (a.get("method", "get") or "get").lower(),
                                 "inputs": []}
                    self.forms.append(self._cur)
                elif tag in ("input", "textarea", "select") and self._cur is not None:
                    self._cur["inputs"].append({
                        "name": a.get("name", ""),
                        "type": (a.get("type", "text") or "text").lower()})

            def handle_endtag(self, tag):
                if tag == "form":
                    self._cur = None

        self._cls = _P

    def parse(self, html_text):
        p = self._cls()
        try:
            p.feed(html_text)
        except Exception:
            pass
        return [f for f in p.forms if any(i["name"] for i in f["inputs"])]


def weak_cipher_accepted(host, port):
    """Try a handshake limited to legacy weak ciphers (3DES/RC4/DES).
    Returns the negotiated cipher name, False if refused, None if untestable."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers("3DES:RC4:DES:EXP:@SECLEVEL=0")
        except Exception:
            return None
        if hasattr(ssl, "TLSVersion"):
            try:
                ctx.maximum_version = ssl.TLSVersion.TLSv1_2  # weak ciphers are <=1.2 anyway
            except Exception:
                pass
        with socket.create_connection((host, port), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                c = ss.cipher()
                return c[0] if c else True
    except Exception:
        return False


class Scanner(object):
    def __init__(self, target, progress=None, deep=True):
        self.input_target = target.strip()
        self.progress = progress or (lambda msg, pct: None)
        self.deep = deep
        self.findings = []
        self.passed = []
        self.redirects = []
        self.cookies = []
        self.tls = None
        self.response = None
        self.final_url = None
        self.base = None

    def log(self, ar, en, pct):
        self.progress({"ar": ar, "en": en}, pct)

    def add_pass(self, ar, en):
        self.passed.append({"ar": ar, "en": en})

    def run(self):
        started = time.time()
        t = self.input_target
        if "://" not in t:
            t = "https://" + t
        parsed = urllib.parse.urlparse(t)
        host = parsed.hostname or ""
        local = is_local_host(host)

        self.log("جاري الاتصال بالموقع...", "Connecting to the target...", 5)
        resp = fetch(t, capture_tls=True)
        if resp.error and parsed.scheme == "https":
            # fall back to http
            t2 = "http://" + host + ((":" + str(parsed.port)) if parsed.port else "") + (parsed.path or "/")
            resp2 = fetch(t2)
            if not resp2.error:
                self.findings.append(finding(
                    "https", "high",
                    "الموقع لا يعمل عبر HTTPS",
                    "Site not available over HTTPS",
                    "الاتصال المشفر فشل والموقع يعمل عبر HTTP فقط؛ كل البيانات تنتقل مكشوفة.",
                    "TLS failed and the site only works over plain HTTP; all data travels in cleartext.",
                    "ثبّت شهادة TLS (مثل Let's Encrypt المجانية) وفعّل HTTPS.",
                    "Install a TLS certificate (e.g. free Let's Encrypt) and enable HTTPS.",
                    resp.error))
                resp = resp2
        if resp.error:
            raise RuntimeError("cannot-connect: %s" % resp.error)
        self.response = resp
        self.final_url = t

        # follow redirect chain manually (up to 5)
        self.log("جاري تتبع إعادة التوجيه...", "Following redirects...", 12)
        cur = resp
        seen = 0
        while cur.status in (301, 302, 303, 307, 308) and cur.header("location") and seen < 5:
            loc = urllib.parse.urljoin(t, cur.header("location"))
            self.redirects.append({"from": t, "to": loc, "status": cur.status})
            t = loc
            cur = fetch(t, capture_tls=True)
            if cur.error:
                break
            self.response = cur
            self.final_url = t
            seen += 1

        p = urllib.parse.urlparse(self.final_url)
        self.base = "%s://%s%s" % (p.scheme, p.hostname,
                                   (":" + str(p.port)) if p.port else "")
        is_https = p.scheme == "https"

        self.log("جاري فحص HTTPS وشهادة TLS...", "Checking HTTPS and the TLS certificate...", 25)
        self._check_https(p, host, local, is_https)

        self.log("جاري فحص هيدرز الأمان...", "Checking security headers...", 40)
        self._check_headers(is_https)

        self.log("جاري فحص أمان الكوكيز...", "Checking cookie security...", 55)
        self._check_cookies(is_https)

        self.log("جاري فحص تسريب المعلومات...", "Checking information disclosure...", 68)
        self._check_disclosure()

        self.log("جاري فحص الملفات الحساسة المكشوفة...", "Probing for exposed sensitive files...", 80)
        self._check_probes()

        self.log("جاري فحص الإعدادات الخاطئة (CORS/الطرق)...", "Checking misconfigurations (CORS/methods)...", 88)
        self._check_misconfig(is_https)

        self.log("جاري تدقيق النماذج (CSRF/كلمات المرور)...", "Auditing forms (CSRF/passwords)...", 93)
        self.forms = self._check_forms(p, is_https)

        if self.deep:
            self.log("جاري اختبار الحقن (XSS/SQLi/تحويل)...", "Testing injection (XSS/SQLi/redirects)...", 96)
            self._check_injection()

        score = 100
        counts = {s: 0 for s in SEV_ORDER}
        for f in self.findings:
            counts[f["sev"]] += 1
            score -= SEV_SCORE[f["sev"]]
        score = max(0, score)
        grade = ("A" if score >= 90 else "B" if score >= 75 else
                 "C" if score >= 60 else "D" if score >= 40 else "F")
        self.log("اكتمل الفحص", "Scan complete", 100)
        return {
            "tool": "WebVuln Scanner", "version": VERSION,
            "target": self.input_target, "final_url": self.final_url,
            "started_at": datetime.datetime.fromtimestamp(started, datetime.timezone.utc).isoformat(),
            "finished_at": now_iso(),
            "duration_s": round(time.time() - started, 2),
            "status": self.response.status,
            "redirects": self.redirects, "tls": self.tls,
            "score": score, "grade": grade, "counts": counts,
            "findings": self.findings, "passed": self.passed,
            "legal_ar": LEGAL_AR, "legal_en": LEGAL_EN,
        }

    # ---------------- individual checks ----------------

    def _check_https(self, p, host, local, is_https):
        port = p.port or (443 if is_https else 80)
        if is_https:
            self.add_pass("الموقع يعمل عبر HTTPS", "Site is served over HTTPS")
            self.tls = extract_tls_info(host, port)
            tls = self.tls
            if tls.get("version"):
                v = tls["version"]
                if v in ("TLSv1.3", "TLSv1.2"):
                    self.add_pass("إصدار TLS حديث (%s)" % v, "Modern TLS version (%s)" % v)
                else:
                    self.findings.append(finding(
                        "https", "high", "إصدار TLS قديم (%s)" % v,
                        "Outdated TLS version (%s)" % v,
                        "السيرفر يتفاوض على إصدار TLS قديم به ثغرات معروفة.",
                        "The server negotiates an outdated TLS version with known flaws.",
                        "عطّل TLS 1.0/1.1 وفعّل TLS 1.2 و 1.3 فقط.",
                        "Disable TLS 1.0/1.1 and enable only TLS 1.2 and 1.3.",
                        "Negotiated: %s" % v))
            cinfo = tls.get("cipher")
            if cinfo and cinfo.get("name"):
                cname = cinfo["name"].upper()
                if any(w in cname for w in ("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "anon")):
                    self.findings.append(finding(
                        "https", "high",
                        "شيفرة TLS ضعيفة قيد الاستخدام: %s" % cinfo["name"],
                        "Weak TLS cipher negotiated: %s" % cinfo["name"],
                        "الشيفرة المتفاوض عليها قابلة للكسر عمليًا (مثل RC4/3DES/EXPORT).",
                        "The negotiated cipher is practically breakable (RC4/3DES/EXPORT class).",
                        "اقصر قائمة الشيفرات على AEAD الحديثة (AES-GCM / ChaCha20-Poly1305).",
                        "Restrict the cipher list to modern AEAD suites (AES-GCM / ChaCha20-Poly1305).",
                        "Negotiated cipher: %s (%s bits)" % (cinfo["name"], cinfo.get("bits"))))
            if self.deep and not local:
                weak = weak_cipher_accepted(host, port)
                if weak:
                    self.findings.append(finding(
                        "https", "high",
                        "السيرفر يقبل شيفرات ضعيفة قديمة",
                        "Server accepts legacy weak ciphers",
                        "نجح تفاوض بشيفرات من عائلة 3DES/RC4/EXPORT؛ يمكّن هجمات مثل SWEET32.",
                        "A handshake with 3DES/RC4/EXPORT-class ciphers succeeded; enables attacks like SWEET32.",
                        "احذف الشيفرات الضعيفة من إعداد TLS للسيرفر.",
                        "Remove weak ciphers from the server TLS configuration.",
                        "Weak handshake succeeded: %s" % weak))
            cert = tls.get("cert")
            if cert:
                subj = (cert.get("subject_cn") or "").strip().lower()
                iss = (cert.get("issuer_cn") or "").strip().lower()
                if subj and iss and subj == iss:
                    self.findings.append(finding(
                        "https", "medium",
                        "شهادة TLS موقعة ذاتيًا",
                        "Self-signed TLS certificate",
                        "الشهادة موقعة من نفسها؛ لا يمكن التحقق من هوية الموقع ويسهل انتحالها (MITM).",
                        "The certificate is self-signed; the site's identity cannot be verified and MITM is easy.",
                        "استخدم شهادة من جهة موثوقة مثل Let's Encrypt.",
                        "Use a certificate from a trusted CA such as Let's Encrypt.",
                        "subject=issuer: %s" % cert.get("subject_cn")))
                dl = cert.get("days_left")
                if dl is not None:
                    if dl < 0:
                        self.findings.append(finding(
                            "https", "critical", "شهادة TLS منتهية الصلاحية",
                            "TLS certificate expired",
                            "الشهادة انتهت؛ المتصفحات ستعرض تحذيرًا والاتصال غير موثوق.",
                            "The certificate has expired; browsers will warn and the connection is untrusted.",
                            "جدّد الشهادة فورًا وأعد تشغيل السيرفر.",
                            "Renew the certificate immediately and reload the server.",
                            "Expired %s days ago" % abs(dl)))
                    elif dl < 30:
                        self.findings.append(finding(
                            "https", "medium",
                            "شهادة TLS تنتهي قريبًا (%d يوم)" % dl,
                            "TLS certificate expires soon (%d days)" % dl,
                            "الشهادة على وشك الانتهاء وقد يتعطل الموقع فجأة للزوار.",
                            "The certificate is about to expire and the site may break for visitors.",
                            "جدّد الشهادة قبل %s." % (cert.get("expires") or ""),
                            "Renew the certificate before %s." % (cert.get("expires") or ""),
                            "Expires: %s" % cert.get("expires")))
                    else:
                        self.add_pass("شهادة TLS صالحة (%d يوم متبقٍ)" % dl,
                                      "Valid TLS certificate (%d days left)" % dl)
            if self.deep and not local:
                for proto, minv, maxv in (
                        ("TLS 1.0", ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1),
                        ("TLS 1.1", ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_1)):
                    accepted = tls_protocol_accepted(host, port, minv, maxv)
                    if accepted:
                        self.findings.append(finding(
                            "https", "medium", "السيرفر يقبل %s القديم" % proto,
                            "Server accepts legacy %s" % proto,
                            "قبول %s يسمح بهجمات تخفيض الإصدار (downgrade)." % proto,
                            "Accepting %s enables protocol downgrade attacks." % proto,
                            "عطّل %s في إعداد TLS الخاص بالسيرفر." % proto,
                            "Disable %s in the server TLS configuration." % proto,
                            "Handshake succeeded with %s" % accepted))
                    elif accepted is False:
                        self.add_pass("السيرفر يرفض %s القديم" % proto,
                                      "Server refuses legacy %s" % proto)
            # does plain http redirect to https?
            if not local:
                http_url = "http://" + host + ((":" + str(p.port)) if p.port and p.port != 443 else "") + "/"
                r2 = fetch(http_url)
                if not r2.error:
                    loc = r2.header("location") or ""
                    if r2.status in (301, 302, 303, 307, 308) and loc.lower().startswith("https://"):
                        self.add_pass("HTTP يحوّل تلقائيًا إلى HTTPS",
                                      "HTTP automatically redirects to HTTPS")
                    elif r2.status == 200:
                        self.findings.append(finding(
                            "https", "high",
                            "HTTP لا يحوّل إلى HTTPS",
                            "HTTP does not redirect to HTTPS",
                            "من يفتح الموقع عبر http:// يتصفحه بدون تشفير وبدون تحويل.",
                            "Anyone opening the site over http:// browses unencrypted with no redirect.",
                            "أضف تحويلًا دائمًا (301) من HTTP إلى HTTPS.",
                            "Add a permanent (301) redirect from HTTP to HTTPS.",
                            "http:// returned status %s" % r2.status))
        else:
            self.findings.append(finding(
                "https", "high", "الموقع يعمل عبر HTTP غير المشفر",
                "Site served over plain HTTP",
                "كل البيانات بين الزائر والسيرفر مكشوفة: كلمات المرور والكوكيز والجلسات.",
                "All data between visitor and server is exposed: passwords, cookies, sessions.",
                "فعّل HTTPS بشهادة TLS ثم حوّل HTTP إلى HTTPS.",
                "Enable HTTPS with a TLS certificate, then redirect HTTP to HTTPS.",
                self.final_url))

    def _check_headers(self, is_https):
        resp = self.response
        for name, sev, tar, ten, dar, den, far, fen in HEADER_CHECKS:
            val = resp.header(name)
            if name == "strict-transport-security" and not is_https:
                continue  # HSTS only meaningful over https; HTTP issue already reported
            if val is None:
                if name == "x-frame-options":
                    csp = resp.header("content-security-policy") or ""
                    if "frame-ancestors" in csp.lower():
                        self.add_pass("حماية Clickjacking عبر CSP frame-ancestors",
                                      "Clickjacking protection via CSP frame-ancestors")
                        continue
                self.findings.append(finding("headers", sev, tar, ten, dar, den, far, fen))
            else:
                if name == "content-security-policy":
                    low = val.lower()
                    if "unsafe-inline" in low or "unsafe-eval" in low:
                        self.findings.append(finding(
                            "headers", "medium",
                            "CSP موجودة لكنها متساهلة (unsafe-inline/unsafe-eval)",
                            "CSP present but weakened (unsafe-inline/unsafe-eval)",
                            "وجود unsafe-inline أو unsafe-eval يلغي معظم حماية CSP ضد XSS.",
                            "unsafe-inline or unsafe-eval cancels most of CSP's XSS protection.",
                            "استخدم nonces أو hashes بدلًا من unsafe-inline، وتجنّب unsafe-eval.",
                            "Use nonces or hashes instead of unsafe-inline, and avoid unsafe-eval.",
                            val[:200]))
                        continue
                    self.add_pass("Content-Security-Policy مفعّلة", "Content-Security-Policy is set")
                elif name == "strict-transport-security":
                    m = re.search(r"max-age=(\d+)", val, re.I)
                    if m and int(m.group(1)) < 15768000:
                        self.findings.append(finding(
                            "headers", "low", "HSTS بمدة max-age قصيرة",
                            "HSTS with a short max-age",
                            "مدة أقل من 6 أشهر تضعف الحماية طويلة المدى.",
                            "A max-age below 6 months weakens long-term protection.",
                            "ارفع max-age إلى 31536000 (سنة) على الأقل.",
                            "Raise max-age to at least 31536000 (one year).",
                            val[:120]))
                    else:
                        self.add_pass("HSTS مفعّل", "HSTS is enabled")
                else:
                    self.add_pass("%s موجود" % name, "%s is set" % name)
        xxp = resp.header("x-xss-protection")
        if xxp and xxp.strip() != "0":
            self.findings.append(finding(
                "headers", "low",
                "X-XSS-Protection القديم مفعّل",
                "Legacy X-XSS-Protection enabled",
                "هذا الهيدر مهجور وقد يسبب ثغرات في المتصفحات القديمة؛ الاعتماد يجب أن يكون على CSP.",
                "This deprecated header can introduce issues in old browsers; rely on CSP instead.",
                "اضبط X-XSS-Protection: 0 واعتمد على Content-Security-Policy.",
                "Set X-XSS-Protection: 0 and rely on Content-Security-Policy.",
                xxp[:80]))

    def _check_cookies(self, is_https):
        raw_cookies = self.response.headers_all("set-cookie")
        if not raw_cookies:
            self.add_pass("لا توجد كوكيز في الاستجابة الرئيسية",
                          "No cookies set by the main response")
            return
        for raw in raw_cookies:
            c = parse_set_cookie(raw)
            self.cookies.append(c)
            name = c["name"] or "(unnamed)"
            is_session = any(h in name.lower() for h in SESSION_HINTS)
            if is_https and not c["secure"]:
                self.findings.append(finding(
                    "cookies", "high" if is_session else "medium",
                    "كوكي بدون علامة Secure: %s" % name,
                    "Cookie missing Secure flag: %s" % name,
                    "الكوكي قد يُرسل عبر اتصال HTTP غير مشفر ويُسرق من الشبكة.",
                    "The cookie can be sent over unencrypted HTTP and stolen off the network.",
                    "أضف علامة Secure لهذا الكوكي.", "Add the Secure flag to this cookie.",
                    "Set-Cookie: %s" % raw[:150]))
            if not c["httponly"]:
                self.findings.append(finding(
                    "cookies", "medium" if is_session else "low",
                    "كوكي بدون علامة HttpOnly: %s" % name,
                    "Cookie missing HttpOnly flag: %s" % name,
                    "يمكن لأي سكربت XSS قراءة هذا الكوكي وسرقة الجلسة.",
                    "Any XSS script can read this cookie and steal the session.",
                    "أضف علامة HttpOnly (خصوصًا لكوكيز الجلسات).",
                    "Add the HttpOnly flag (especially for session cookies).",
                    "Set-Cookie: %s" % raw[:150]))
            ss = (c["samesite"] or "").lower()
            if not ss:
                self.findings.append(finding(
                    "cookies", "low",
                    "كوكي بدون SameSite: %s" % name,
                    "Cookie missing SameSite: %s" % name,
                    "بدون SameSite يبقى الموقع أكثر عرضة لهجمات CSRF.",
                    "Without SameSite the site is more exposed to CSRF attacks.",
                    "اضبط SameSite=Lax أو Strict حسب الحاجة.",
                    "Set SameSite=Lax or Strict as appropriate.",
                    "Set-Cookie: %s" % raw[:150]))
            elif ss == "none" and not c["secure"]:
                self.findings.append(finding(
                    "cookies", "medium",
                    "SameSite=None بدون Secure: %s" % name,
                    "SameSite=None without Secure: %s" % name,
                    "هذه التركيبة تسمح بإرسال الكوكي بين المواقع بدون تشفير.",
                    "This combination allows the cookie cross-site without encryption.",
                    "مع SameSite=None يجب إضافة Secure دائمًا.",
                    "SameSite=None must always come with Secure.",
                    "Set-Cookie: %s" % raw[:150]))
            if c["secure"] and c["httponly"] and ss in ("lax", "strict"):
                self.add_pass("كوكي مؤمّن بالكامل: %s" % name,
                              "Fully hardened cookie: %s" % name)

    def _check_disclosure(self):
        resp = self.response
        for name in DISCLOSURE_HEADERS:
            val = resp.header(name)
            if val:
                has_version = bool(re.search(r"\d+\.\d+", val))
                self.findings.append(finding(
                    "disclosure", "low" if has_version else "info",
                    "تسريب معلومات السيرفر: %s" % name,
                    "Server information disclosure: %s" % name,
                    "كشف نوع وإصدار السيرفر يساعد المهاجم على اختيار الثغرات المناسبة.",
                    "Revealing server type and version helps an attacker pick matching exploits.",
                    "أخفِ أو قلّل هذا الهيدر من إعدادات السيرفر (ServerTokens Prod في Apache مثلًا).",
                    "Hide or minimize this header in the server config (e.g. ServerTokens Prod in Apache).",
                    "%s: %s" % (name, val[:120])))
        body = self.response.body[:MAX_BODY]
        try:
            text = body.decode("utf-8", "replace")
        except Exception:
            text = ""
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', text, re.I)
        if m:
            self.findings.append(finding(
                "disclosure", "info",
                "تسريب نظام إدارة المحتوى: %s" % m.group(1)[:60],
                "CMS fingerprint leaked: %s" % m.group(1)[:60],
                "وسم generator يكشف التقنية والإصدار المستخدمين.",
                "The generator meta tag reveals the technology and version in use.",
                "احذف وسم generator أو أخفِ الإصدار.",
                "Remove the generator tag or hide the version.",
                m.group(0)[:150]))

    def _check_probes(self):
        if not self.deep:
            return
        for path, sev, matcher, tar, ten, dar, den, far, fen in PROBE_PATHS:
            url = self.base + path
            r = fetch(url)
            if r.error:
                continue
            try:
                hit = matcher(r.status, r.body[:4096])
            except Exception:
                hit = False
            if hit:
                self.findings.append(finding("exposure", sev, tar, ten, dar, den, far, fen,
                                             "%s -> HTTP %s" % (path, r.status)))

    def _check_misconfig(self, is_https):
        # CORS check with a hostile Origin
        r = fetch(self.final_url, extra_headers={"Origin": "https://evil-scanner-test.invalid"})
        if not r.error:
            acao = r.header("access-control-allow-origin")
            acac = (r.header("access-control-allow-credentials") or "").lower()
            if acao:
                if acao.strip() == "*" and acac == "true":
                    self.findings.append(finding(
                        "misconfig", "high",
                        "CORS يجمع wildcard مع credentials",
                        "CORS wildcard combined with credentials",
                        "الجمع بين Access-Control-Allow-Origin: * و credentials يكسر نموذج الأمان.",
                        "Combining Allow-Origin: * with credentials breaks the browser security model.",
                        "حدّد النطاقات المسموحة صراحة بدل *.",
                        "List allowed origins explicitly instead of *.",
                        "ACAO: %s | ACAC: %s" % (acao, acac)))
                elif "evil-scanner-test.invalid" in acao:
                    self.findings.append(finding(
                        "misconfig", "high",
                        "CORS يعكس أي Origin عشوائي",
                        "CORS reflects arbitrary Origin",
                        "السيرفر يعكس أي Origin يطلبه العميل؛ أي موقع يستطيع قراءة الردود بصلاحيات المستخدم.",
                        "The server reflects any Origin; any site can read responses with the user's privileges.",
                        "استخدم قائمة بيضاء ثابتة بالنطاقات الموثوقة.",
                        "Use a fixed whitelist of trusted origins.",
                        "Origin evil-scanner-test.invalid was reflected"))
                elif acao.strip() == "*":
                    self.findings.append(finding(
                        "misconfig", "low",
                        "CORS مفتوح للجميع (Allow-Origin: *)",
                        "CORS open to everyone (Allow-Origin: *)",
                        "أي موقع يمكنه قراءة الردود العامة عبر المتصفح. مقبول للـ API العامة فقط.",
                        "Any site can read public responses via the browser. Acceptable only for public APIs.",
                        "إن لم تكن API عامة، قيّد النطاقات المسموحة.",
                        "Unless this is a public API, restrict the allowed origins.",
                        "ACAO: *"))
        # OPTIONS / allowed methods
        r = fetch(self.final_url, method="OPTIONS")
        if not r.error:
            allow = r.header("allow") or r.header("public") or ""
            if allow:
                methods = [m.strip().upper() for m in allow.split(",")]
                dangerous = [m for m in methods if m in ("PUT", "DELETE", "TRACE", "CONNECT")]
                if dangerous:
                    self.findings.append(finding(
                        "misconfig", "medium",
                        "طرق HTTP خطيرة مفعّلة: %s" % ", ".join(dangerous),
                        "Dangerous HTTP methods enabled: %s" % ", ".join(dangerous),
                        "طرق مثل PUT/DELETE/TRACE قد تسمح برفع أو حذف ملفات أو هجمات Cross-Site Tracing.",
                        "Methods like PUT/DELETE/TRACE may allow file upload/deletion or Cross-Site Tracing.",
                        "عطّل الطرق غير المستخدمة في إعداد السيرفر.",
                        "Disable unused methods in the server configuration.",
                        "Allow: %s" % allow[:120]))
                else:
                    self.add_pass("طرق HTTP المسموحة آمنة (%s)" % allow[:60],
                                  "Allowed HTTP methods are safe (%s)" % allow[:60])
        # TRACE probe
        r = fetch(self.final_url, method="TRACE")
        if not r.error and r.status == 200 and b"TRACE" in r.body[:200]:
            self.findings.append(finding(
                "misconfig", "high",
                "طريقة TRACE مفعّلة (ثغرة XST)",
                "TRACE method enabled (XST flaw)",
                "TRACE يعكس الطلب ويمكّن سرقة الكوكيز حتى مع HttpOnly عبر Cross-Site Tracing.",
                "TRACE echoes the request and enables cookie theft even with HttpOnly via XST.",
                "عطّل TRACE (TraceEnable off في Apache).",
                "Disable TRACE (TraceEnable off in Apache).",
                "TRACE returned HTTP 200 with echoed request"))
        # Mixed content on https pages
        if is_https:
            text = self.response.body[:MAX_BODY].decode("utf-8", "replace")
            mixed = re.findall(r'(?:src|href)=["\']http://[^"\'<>\s]+', text, re.I)
            mixed = [m for m in mixed if "w3.org" not in m and "schema" not in m]
            if mixed:
                self.findings.append(finding(
                    "misconfig", "medium",
                    "محتوى مختلط: موارد HTTP داخل صفحة HTTPS",
                    "Mixed content: HTTP resources inside an HTTPS page",
                    "تحميل سكربتات أو صور عبر HTTP داخل صفحة مشفرة يسمح بحقن محتوى خبيث.",
                    "Loading scripts or images over HTTP inside an encrypted page allows content injection.",
                    "حمّل كل الموارد عبر HTTPS أو استخدم روابط نسبية.",
                    "Load all resources over HTTPS or use relative URLs.",
                    "; ".join(m[:80] for m in mixed[:5])))
            else:
                self.add_pass("لا يوجد محتوى مختلط", "No mixed content found")

    def _check_forms(self, p, is_https):
        """Parse forms from the main page and audit them for CSRF and transport flaws."""
        try:
            text = self.response.body[:MAX_BODY].decode("utf-8", "replace")
        except Exception:
            return []
        forms = FormParser().parse(text)
        for f in forms:
            action = f["action"] or self.final_url
            action = urllib.parse.urljoin(self.final_url, action)
            names = [i["name"] for i in f["inputs"] if i["name"]]
            types = [i["type"] for i in f["inputs"]]
            label = action.replace(self.base, "") or "/"
            has_password = "password" in types
            if has_password and not is_https:
                self.findings.append(finding(
                    "forms", "high",
                    "نموذج كلمة مرور عبر HTTP غير المشفر: %s" % label,
                    "Password form over plain HTTP: %s" % label,
                    "بيانات الدخول تنتقل مكشوفة عبر الشبكة ويمكن اعتراضها.",
                    "Credentials travel in cleartext and can be intercepted.",
                    "قدّم النموذج عبر HTTPS فقط، وفعّل HSTS.",
                    "Serve the form over HTTPS only, and enable HSTS.",
                    "<form action=%s method=%s> with password field on %s" % (action, f["method"], self.final_url)))
            if has_password and is_https and action.startswith("http://"):
                self.findings.append(finding(
                    "forms", "high",
                    "نموذج كلمة مرور يُرسل لوجهة HTTP: %s" % label,
                    "Password form posts to an HTTP endpoint: %s" % label,
                    "الصفحة مشفرة لكن النموذج يرسل كلمة المرور لرابط غير مشفر.",
                    "The page is encrypted but the form posts the password to plain HTTP.",
                    "غيّر action النموذج إلى رابط HTTPS.",
                    "Point the form action at an HTTPS URL.",
                    "form action=%s" % action))
            if f["method"] == "post":
                has_csrf = any(any(h in n.lower() for h in CSRF_NAMES) for n in names)
                if not has_csrf:
                    self.findings.append(finding(
                        "forms", "medium",
                        "نموذج POST بدون رمز حماية CSRF: %s" % label,
                        "POST form without a CSRF token: %s" % label,
                        "لا يوجد حقل token مخفي؛ يمكن لموقع خبيث تنفيذ الطلب باسم المستخدم (CSRF).",
                        "No hidden token field; a malicious site can submit this form as the user (CSRF).",
                        "أضف رمز CSRF فريد لكل جلسة وتحقق منه في السيرفر، واضبط SameSite للكوكيز.",
                        "Add a per-session CSRF token verified server-side, and set SameSite cookies.",
                        "<form action=%s method=post> fields: %s" % (action, ", ".join(names[:8]))))
        if forms:
            self.add_pass("تم تدقيق %d نموذج في الصفحة" % len(forms),
                          "Audited %d form(s) on the page" % len(forms))
        return forms

    def _injection_points(self, forms):
        """Collect (kind, url, param, method, fields) test points, bounded for speed."""
        points = []
        qs = urllib.parse.parse_qsl(urllib.parse.urlparse(self.final_url).query)
        for name, _val in qs:
            points.append(("query", self.final_url, name, "get", None))
        for f in forms or []:
            action = urllib.parse.urljoin(self.final_url, f["action"] or self.final_url)
            for i in f["inputs"]:
                if i["name"] and i["type"] not in ("submit", "button", "file", "checkbox", "radio", "hidden", "password"):
                    points.append(("form", action, i["name"], f["method"],
                                   [x["name"] for x in f["inputs"] if x["name"]]))
        # de-duplicate (url, param) and bound the count
        seen = set()
        out = []
        for pt in points:
            key = (pt[1], pt[2])
            if key not in seen:
                seen.add(key)
                out.append(pt)
            if len(out) >= MAX_INJECTION_POINTS:
                break
        return out

    def _build_probe_url(self, url, param, value, fields):
        pr = urllib.parse.urlparse(url)
        qs = dict(urllib.parse.parse_qsl(pr.query))
        if fields:
            for f in fields:
                qs.setdefault(f, "1")
        qs[param] = value
        return urllib.parse.urlunparse(pr._replace(query=urllib.parse.urlencode(qs)))

    def _check_injection(self):
        points = self._injection_points(getattr(self, "forms", []))
        if not points:
            self.add_pass("لا توجد نقاط إدخال لاختبار الحقن عليها",
                          "No input points found for injection testing")
            return
        xss_tested = sqli_ok = 0
        for kind, url, param, method, fields in points:
            # ---- reflected XSS canary ----
            probe = self._build_probe_url(url, param, XSS_CANARY, fields)
            r = fetch(probe, method="GET")
            if not r.error:
                body = r.body[:MAX_BODY]
                text = body.decode("utf-8", "replace")
                if XSS_CANARY in text:
                    idx = text.find(XSS_CANARY)
                    ctx = text[max(0, idx - 60):idx + len(XSS_CANARY) + 40]
                    self.findings.append(finding(
                        "injection", "high",
                        "XSS منعكس (Reflected XSS) في المعامل: %s" % param,
                        "Reflected XSS in parameter: %s" % param,
                        "القيمة المرسلة تنعكس في الصفحة كما هي بدون ترميز؛ يمكن تنفيذ JavaScript خبيث في متصفح الضحية لسرقة الجلسة.",
                        "The sent value is reflected unencoded; malicious JavaScript can run in the victim's browser to steal sessions.",
                        "رمّز كل المخرجات حسب السياق (HTML/attribute/JS)، وفعّل CSP صارمة.",
                        "Encode all output per context (HTML/attribute/JS), and deploy a strict CSP.",
                        "Reflected raw in response:\n...%s..." % ctx.replace("\n", " "),
                        "افتح: %s\nثم جرّب حمولة مثل: \"><script>alert(document.cookie)</script>" % probe,
                        "Open: %s\nThen try a payload like: \"><script>alert(document.cookie)</script>" % probe))
                else:
                    import html as _h
                    if _h.escape(XSS_CANARY) in text or urllib.parse.quote(XSS_CANARY) in text:
                        xss_tested += 1
            # ---- error-based SQLi ----
            hit = None
            for q in SQLI_PROBES:
                probe = self._build_probe_url(url, param, "1" + q, fields)
                r = fetch(probe, method="GET")
                if r.error:
                    continue
                text = r.body[:MAX_BODY].decode("utf-8", "replace")
                for rx, db in SQLI_ERROR_RES:
                    m = rx.search(text)
                    if m:
                        hit = (q, db, m.group(0))
                        break
                if hit:
                    break
            if hit:
                q, db, snippet = hit
                self.findings.append(finding(
                    "injection", "critical",
                    "حقن SQL (SQLi) في المعامل: %s (%s)" % (param, db),
                    "SQL injection in parameter: %s (%s)" % (param, db),
                    "إدخال علامة اقتباس أظهر خطأ قاعدة بيانات %s في الصفحة؛ غالبًا يمكن استخراج كامل قاعدة البيانات." % db,
                    "A quote character triggered a %s database error in the page; the full database can likely be extracted." % db,
                    "استخدم استعلامات مُعدّة (prepared statements) حصريًا، وقلّل صلاحيات حساب القاعدة، وأخفِ أخطاء SQL عن المستخدم.",
                    "Use prepared statements exclusively, least-privilege DB accounts, and never show SQL errors to users.",
                    "Probe %r produced %s error: %s" % (q, db, snippet[:150]),
                    "افتح: %s\nثم جرّب أدوات مثل sqlmap على هذا المعامل في بيئة اختبار." % self._build_probe_url(url, param, "1'", fields),
                    "Open: %s\nThen validate with sqlmap against this parameter in a lab." % self._build_probe_url(url, param, "1'", fields)))
            else:
                sqli_ok += 1
            # ---- open redirect ----
            if param.lower() in OPEN_REDIRECT_PARAMS:
                probe = self._build_probe_url(url, param, "https://wvs-redirect-test.invalid/", fields)
                r = fetch(probe, method="GET")
                if not r.error and r.status in (301, 302, 303, 307, 308):
                    loc = r.header("location") or ""
                    if "wvs-redirect-test.invalid" in loc:
                        self.findings.append(finding(
                            "injection", "medium",
                            "تحويل مفتوح (Open Redirect) في المعامل: %s" % param,
                            "Open redirect in parameter: %s" % param,
                            "يمكن توجيه المستخدمين لموقع تصيّد عبر رابط يبدو من نطاقك.",
                            "Users can be bounced to a phishing site through a link on your domain.",
                            "استخدم قائمة بيضاء بالوجهات المسموحة أو روابط نسبية فقط.",
                            "Use an allowlist of destinations or relative URLs only.",
                            "Location: %s" % loc[:150],
                            "افتح: %s ولاحظ أن المتصفح يذهب لموقع خارجي." % probe,
                            "Open: %s and notice the browser lands on an external site." % probe))
        if xss_tested:
            self.add_pass("المخرجات مرمّزة ضد XSS في %d نقطة اختبار" % xss_tested,
                          "Output is XSS-encoded at %d tested point(s)" % xss_tested)
        if sqli_ok:
            self.add_pass("لا أخطاء SQL ظاهرة في %d نقطة اختبار" % sqli_ok,
                          "No SQL errors surfaced at %d tested point(s)" % sqli_ok)


# ---------------- HTML report ----------------

REPORT_CSS = """
:root{--bg:#f5f7fb;--card:#ffffff;--ink:#1c2434;--muted:#667085;--line:#e4e9f2;
--crit:#b42318;--high:#dc6803;--med:#b54708;--low:#026aa2;--info:#667085;--ok:#067647;
--accent:#155eef;}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',Tahoma,Arial,sans-serif;background:var(--bg);color:var(--ink);line-height:1.7}
.wrap{max-width:980px;margin:0 auto;padding:24px 16px 64px}
header.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;padding:18px 0}
.brand{font-size:1.5rem;font-weight:800}
.brand small{display:block;font-size:.8rem;color:var(--muted);font-weight:400}
.langbtn{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:8px 18px;
cursor:pointer;font-weight:700;color:var(--accent);font-size:.95rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px;margin-bottom:16px}
.score-row{display:flex;gap:16px;flex-wrap:wrap;align-items:center}
.gauge{width:110px;height:110px;border-radius:50%;display:flex;flex-direction:column;align-items:center;
justify-content:center;font-weight:800;color:#fff;flex-shrink:0}
.gauge .num{font-size:2rem;line-height:1}.gauge .gr{font-size:1rem;opacity:.9}
.meta{color:var(--muted);font-size:.9rem}
.meta b{color:var(--ink)}
.pills{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.pill{border-radius:999px;padding:4px 14px;font-size:.85rem;font-weight:700;color:#fff}
.badge{display:inline-block;min-width:74px;text-align:center;border-radius:8px;padding:2px 10px;
font-size:.78rem;font-weight:800;color:#fff}
.c-critical{background:var(--crit)}.c-high{background:var(--high)}.c-medium{background:var(--med)}
.c-low{background:var(--low)}.c-info{background:var(--info)}.c-pass{background:var(--ok)}
.finding{border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:10px;background:#fdfdfe}
.finding h3{font-size:1rem;margin:6px 0}
.finding .row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.finding p{font-size:.92rem;color:#344054;margin:4px 0}
.finding .fix{background:#eef4ff;border-radius:8px;padding:8px 12px;font-size:.9rem;margin-top:6px;color:#175cd3}
.finding .ev{direction:ltr;text-align:left;background:#f2f4f7;border-radius:8px;padding:6px 10px;
font-family:Consolas,monospace;font-size:.8rem;color:#475467;overflow-x:auto;white-space:pre-wrap;margin-top:6px}
.finding .repro{direction:ltr;text-align:left;background:#fff8eb;border:1px solid #fde4b5;border-radius:8px;
padding:8px 12px;font-family:Consolas,monospace;font-size:.8rem;color:#7a4a08;overflow-x:auto;
white-space:pre-wrap;margin-top:6px}
.legal{background:#fff7ed;border:1px solid #fed7aa;color:#9a3412;border-radius:12px;
padding:12px 16px;font-size:.88rem;margin-bottom:16px}
h2.sec{font-size:1.1rem;margin:22px 0 10px}
.pass li{font-size:.92rem;color:#067647;margin:3px 0;list-style:none}
.pass li:before{content:"\\2713  ";font-weight:800}
footer{color:var(--muted);font-size:.8rem;text-align:center;margin-top:30px}
.cat{font-size:.72rem;font-weight:800;color:var(--muted);text-transform:uppercase;letter-spacing:.5px}
"""

REPORT_JS = r"""
let LANG='ar';
const T={
 title:{ar:'تقرير فحص ثغرات الويب',en:'Web Vulnerability Scan Report'},
 score:{ar:'نتيجة الأمان',en:'Security score'},
 target:{ar:'الهدف',en:'Target'},final:{ar:'الرابط النهائي',en:'Final URL'},
 status:{ar:'حالة HTTP',en:'HTTP status'},dur:{ar:'مدة الفحص',en:'Scan duration'},
 when:{ar:'تاريخ الفحص',en:'Scanned at'},sec:{ar:'ث',en:'s'},
 findings:{ar:'النتائج',en:'Findings'},passed:{ar:'فحوصات سليمة',en:'Passed checks'},
 fix:{ar:'الحل',en:'Fix'},ev:{ar:'الدليل',en:'Evidence'},
 counts:{critical:{ar:'حرجة',en:'Critical'},high:{ar:'عالية',en:'High'},medium:{ar:'متوسطة',en:'Medium'},
 low:{ar:'منخفضة',en:'Low'},info:{ar:'معلومات',en:'Info'}},
 nofind:{ar:'لا توجد نتائج — ممتاز!',en:'No findings — excellent!'},
 cats:{headers:{ar:'هيدرز الأمان',en:'Security headers'},https:{ar:'HTTPS و TLS',en:'HTTPS & TLS'},
 cookies:{ar:'أمان الكوكيز',en:'Cookie security'},disclosure:{ar:'تسريب معلومات',en:'Info disclosure'},
 exposure:{ar:'ملفات مكشوفة',en:'Exposed files'},misconfig:{ar:'إعدادات خاطئة',en:'Misconfiguration'},
 injection:{ar:'حقن (XSS/SQLi)',en:'Injection (XSS/SQLi)'},forms:{ar:'نماذج الإدخال',en:'Input forms'}}
};
function esc(s){return String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function gradeColor(g){return {A:'#067647',B:'#079455',C:'#b54708',D:'#dc6803',F:'#b42318'}[g]||'#667085'}
function render(){
 const d=window.SCAN_DATA;
 document.documentElement.lang=LANG;document.documentElement.dir=LANG==='ar'?'rtl':'ltr';
 let pills='';
 for(const s of ['critical','high','medium','low','info'])
   pills+=`<span class="pill c-${s}">${T.counts[s][LANG]}: ${d.counts[s]||0}</span>`;
 let fh='';
 if(!d.findings.length)fh=`<div class="card"><b>${T.nofind[LANG]}</b></div>`;
 else{
  const order={critical:0,high:1,medium:2,low:3,info:4};
  const fs=[...d.findings].sort((a,b)=>order[a.sev]-order[b.sev]);
  for(const f of fs){
   fh+=`<div class="finding"><div class="row"><span class="badge c-${f.sev}">${T.counts[f.sev][LANG]}</span>
   <span class="cat">${(T.cats[f.cat]||{})[LANG]||f.cat}</span></div>
   <h3>${esc(f['title_'+LANG])}</h3>
   <p>${esc(f['desc_'+LANG])}</p>
   <div class="fix">🛠 <b>${T.fix[LANG]}:</b> ${esc(f['fix_'+LANG])}</div>
   ${f.evidence?`<div class="ev">${esc(f.evidence)}</div>`:''}
   ${f['repro_'+LANG]?`<div class="repro">↻ <b>${T.repro[LANG]}:</b>\n${esc(f['repro_'+LANG])}</div>`:''}</div>`;
  }
 }
 let ph='<ul class="pass">';for(const p of d.passed)ph+=`<li>${esc(p[LANG])}</li>`;ph+='</ul>';
 document.getElementById('app').innerHTML=`
 <header class="top"><div class="brand">🛡 WebVuln Scanner<small>${T.title[LANG]}</small></div>
 <button class="langbtn" onclick="LANG=LANG==='ar'?'en':'ar';render()">${LANG==='ar'?'English':'العربية'}</button></header>
 <div class="legal">⚠ ${esc(LANG==='ar'?d.legal_ar:d.legal_en)}</div>
 <div class="card"><div class="score-row">
  <div class="gauge" style="background:${gradeColor(d.grade)}"><span class="num">${d.score}</span><span class="gr">${d.grade}</span></div>
  <div class="meta">
   <div><b>${T.target[LANG]}:</b> ${esc(d.target)}</div>
   <div><b>${T.final[LANG]}:</b> ${esc(d.final_url)}</div>
   <div><b>${T.status[LANG]}:</b> ${d.status} &nbsp; <b>${T.dur[LANG]}:</b> ${d.duration_s}${T.sec[LANG]}</div>
   <div><b>${T.when[LANG]}:</b> ${esc(d.finished_at)}</div>
   <div class="pills">${pills}</div>
  </div></div></div>
 <h2 class="sec">${T.findings[LANG]} (${d.findings.length})</h2>${fh}
 <h2 class="sec">${T.passed[LANG]} (${d.passed.length})</h2><div class="card">${ph}</div>`;
}
render();
"""


def build_report_html(result):
    data = json.dumps(result, ensure_ascii=False)
    return ("<!DOCTYPE html><html lang=\"ar\" dir=\"rtl\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>WebVuln Scanner - Report</title><style>" + REPORT_CSS + "</style></head>"
            "<body><div class=\"wrap\" id=\"app\"></div>"
            "<script>window.SCAN_DATA=" + data + ";</script>"
            "<script>" + REPORT_JS + "</script></body></html>")


# ---------------- local web UI ----------------

UI_PAGE = """<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WebVuln Scanner</title><style>__CSS__
.hero{text-align:center;padding:34px 0 10px}.hero h1{font-size:2rem}
.hero p{color:var(--muted)}
.scanbox{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:24px;margin:18px auto;max-width:640px}
input[type=text]{width:100%;padding:14px;border:1px solid var(--line);border-radius:10px;font-size:1rem;
direction:ltr;text-align:left;margin-bottom:14px}
.auth{display:flex;gap:10px;align-items:flex-start;background:#fff7ed;border:1px solid #fed7aa;
border-radius:10px;padding:12px;font-size:.88rem;color:#9a3412;margin-bottom:14px}
.auth input{margin-top:4px}
.bigbtn{width:100%;padding:15px;border:0;border-radius:12px;background:var(--accent);color:#fff;
font-size:1.15rem;font-weight:800;cursor:pointer}
.bigbtn:disabled{background:#98a2b3;cursor:not-allowed}
.progwrap{display:none;margin-top:16px}
.bar{height:10px;background:#eaecf0;border-radius:999px;overflow:hidden}
.bar>div{height:100%;background:var(--accent);width:0%;transition:width .4s}
.pmsg{text-align:center;color:var(--muted);font-size:.9rem;margin-top:8px}
#result{display:none;margin-top:20px}
#rframe{width:100%;height:75vh;border:1px solid var(--line);border-radius:14px;background:#fff}
.dl{display:inline-block;margin:10px 0;color:var(--accent);font-weight:700}
.err{background:#fef3f2;border:1px solid #fecdca;color:#b42318;border-radius:10px;padding:12px;display:none;margin-top:14px}
</style></head><body><div class="wrap">
<header class="top"><div class="brand">🛡 WebVuln Scanner<small id="tag"></small></div>
<button class="langbtn" id="langbtn">English</button></header>
<div class="legal" id="legal"></div>
<div class="scanbox">
<input type="text" id="target" placeholder="https://example.com">
<label class="auth"><input type="checkbox" id="authok"><span id="authtxt"></span></label>
<button class="bigbtn" id="scanbtn"></button>
<div class="progwrap" id="progwrap"><div class="bar"><div id="barfill"></div></div><div class="pmsg" id="pmsg"></div></div>
<div class="err" id="err"></div>
</div>
<div id="result"><a class="dl" id="dllink" href="#" download="webvuln-report.html">⬇ <span id="dltxt"></span></a>
<iframe id="rframe"></iframe></div>
<footer>WebVuln Scanner v__VER__ · __FOOT__</footer>
</div>
<script>
let LANG='ar';
const S={tag:{ar:'ماسح ثغرات المواقع',en:'Website vulnerability scanner'},
legal:{ar:'⚠ __LEGAL_AR__',en:'⚠ __LEGAL_EN__'},
auth:{ar:'أؤكد أنني مالك هذا الموقع أو لديّ إذن كتابي صريح بفحصه.',
en:'I confirm that I own this site or have explicit written permission to scan it.'},
scan:{ar:'افحص الموقع',en:'Scan the site'},
scanning:{ar:'جاري الفحص...',en:'Scanning...'},
dl:{ar:'تحميل التقرير (HTML)',en:'Download report (HTML)'},
foot:{ar:'افحص فقط ما تملكه أو ما أُذن لك باختباره',en:'Scan only what you own or are authorized to test'},
need:{ar:'اكتب رابط الموقع أولًا وفعّل خانة التأكيد',en:'Enter a URL and tick the confirmation box first'},
err:{ar:'حدث خطأ أثناء الفحص: ',en:'Scan failed: '}};
function apply(){document.documentElement.lang=LANG;document.documentElement.dir=LANG==='ar'?'rtl':'ltr';
document.getElementById('tag').textContent=S.tag[LANG];
document.getElementById('legal').textContent=S.legal[LANG];
document.getElementById('authtxt').textContent=S.auth[LANG];
document.getElementById('scanbtn').textContent=S.scan[LANG];
document.getElementById('dltxt').textContent=S.dl[LANG];
document.getElementById('langbtn').textContent=LANG==='ar'?'English':'العربية';}
document.getElementById('langbtn').onclick=()=>{LANG=LANG==='ar'?'en':'ar';apply();};
let job=null,timer=null;
document.getElementById('scanbtn').onclick=async()=>{
 const t=document.getElementById('target').value.trim();
 if(!t||!document.getElementById('authok').checked){alert(S.need[LANG]);return;}
 document.getElementById('err').style.display='none';
 document.getElementById('result').style.display='none';
 document.getElementById('progwrap').style.display='block';
 document.getElementById('scanbtn').disabled=true;
 document.getElementById('scanbtn').textContent=S.scanning[LANG];
 const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},
 body:JSON.stringify({target:t})});
 const j=await r.json();job=j.job;
 timer=setInterval(poll,600);poll();
};
async function poll(){
 if(!job)return;
 const r=await fetch('/api/status?job='+job);const s=await r.json();
 document.getElementById('barfill').style.width=s.pct+'%';
 document.getElementById('pmsg').textContent=LANG==='ar'?s.msg_ar:s.msg_en;
 if(s.error){clearInterval(timer);done();const e=document.getElementById('err');
 e.textContent=S.err[LANG]+s.error;e.style.display='block';return;}
 if(s.done){clearInterval(timer);done();
  document.getElementById('result').style.display='block';
  document.getElementById('rframe').src='/api/report.html?job='+job;
  document.getElementById('dllink').href='/api/report.html?job='+job;}
}
function done(){document.getElementById('scanbtn').disabled=false;
document.getElementById('scanbtn').textContent=S.scan[LANG];}
apply();
</script></body></html>"""


class JobStore(object):
    def __init__(self):
        self.jobs = {}
        self.lock = threading.Lock()
        self.n = 0

    def create(self, target):
        with self.lock:
            self.n += 1
            jid = "job-%d" % self.n
            self.jobs[jid] = {"pct": 0, "msg_ar": "في الانتظار...", "msg_en": "Queued...",
                              "done": False, "error": None, "result": None, "html": None}
        t = threading.Thread(target=self._run, args=(jid, target), daemon=True)
        t.start()
        return jid

    def _run(self, jid, target):
        def prog(msg, pct):
            with self.lock:
                self.jobs[jid]["pct"] = pct
                self.jobs[jid]["msg_ar"] = msg.get("ar", "")
                self.jobs[jid]["msg_en"] = msg.get("en", "")
        try:
            res = Scanner(target, progress=prog).run()
            html = build_report_html(res)
            with self.lock:
                self.jobs[jid]["result"] = res
                self.jobs[jid]["html"] = html
                self.jobs[jid]["done"] = True
                self.jobs[jid]["pct"] = 100
        except Exception as e:
            with self.lock:
                self.jobs[jid]["error"] = str(e)
                self.jobs[jid]["done"] = True


def serve(host="127.0.0.1", port=8000):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    store = JobStore()
    page = (UI_PAGE.replace("__CSS__", REPORT_CSS)
            .replace("__LEGAL_AR__", LEGAL_AR).replace("__LEGAL_EN__", LEGAL_EN)
            .replace("__VER__", VERSION)
            .replace("__FOOT__", ""))
    page_bytes = page.encode("utf-8")

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
            data = body if isinstance(body, bytes) else body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            if u.path == "/":
                self._send(200, page_bytes)
            elif u.path == "/api/status":
                jid = (q.get("job") or [""])[0]
                j = store.jobs.get(jid)
                if not j:
                    self._send(404, json.dumps({"error": "no-such-job"}), "application/json")
                    return
                self._send(200, json.dumps({k: j[k] for k in ("pct", "msg_ar", "msg_en", "done", "error")},
                                           ensure_ascii=False), "application/json")
            elif u.path == "/api/report.html":
                jid = (q.get("job") or [""])[0]
                j = store.jobs.get(jid)
                if not j or not j.get("html"):
                    self._send(404, "report not ready", "text/plain; charset=utf-8")
                    return
                self._send(200, j["html"])
            else:
                self._send(404, "not found", "text/plain; charset=utf-8")

        def do_POST(self):
            u = urllib.parse.urlparse(self.path)
            if u.path == "/api/scan":
                ln = int(self.headers.get("Content-Length") or 0)
                try:
                    body = json.loads(self.rfile.read(ln) or b"{}")
                except Exception:
                    body = {}
                target = str(body.get("target", "")).strip()
                if not target:
                    self._send(400, json.dumps({"error": "no-target"}), "application/json")
                    return
                jid = store.create(target)
                self._send(200, json.dumps({"job": jid}), "application/json")
            else:
                self._send(404, "not found", "text/plain; charset=utf-8")

    srv = ThreadingHTTPServer((host, port), H)
    url = "http://%s:%d/" % (host, srv.server_address[1])
    print("")
    print("  🛡  WebVuln Scanner v%s" % VERSION)
    print("  الواجهة تعمل الآن على:  %s" % url)
    print("  UI is running at:       %s" % url)
    print("")
    print("  %s" % LEGAL_AR)
    print("  %s" % LEGAL_EN)
    print("")
    print("  افتح الرابط في المتصفح. للإيقاف: Ctrl+C")
    print("  Open the URL in your browser. Stop with Ctrl+C")
    try:
        import webbrowser
        webbrowser.open(url)
    except Exception:
        pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n  تم الإيقاف / stopped.")


# ---------------- CLI ----------------

BANNER = r"""
 __        __   _    __   __      _       
 \ \      / /__| |__\ \ / /_   _| |_ __  
  \ \ /\ / / _ \ '_ \\ \ / / | | | | '_ \ 
   \ V  V /  __/ |_) |\ V /| |_| | | | | |
    \_/\_/ \___|_.__/  \_/  \__,_|_|_| |_|
"""


def confirm_interactive(yes_flag):
    if yes_flag:
        return True
    print(BANNER)
    print(LEGAL_AR)
    print(LEGAL_EN)
    if not sys.stdin.isatty():
        print("\nNon-interactive run: pass --yes after reading the legal notice.")
        return False
    ans = input("\nهل تملك هذا الموقع أو لديك إذن بفحصه؟ / Do you own this site or have permission? [yes/N]: ")
    return ans.strip().lower() == "yes"


def cmd_scan(args):
    if not confirm_interactive(args.yes):
        print("تم الإلغاء / aborted.")
        return 2

    def prog(msg, pct):
        print("\r[%3d%%] %-60s" % (pct, msg["en"]), end="", flush=True)

    try:
        res = Scanner(args.url, progress=prog, deep=not args.no_deep).run()
    except RuntimeError as e:
        print("\nفشل الاتصال بالهدف / failed to reach target: %s" % e)
        return 1
    print("")
    out = args.output or "webvuln-report.html"
    with open(out, "w", encoding="utf-8") as f:
        f.write(build_report_html(res))
    c = res["counts"]
    print("")
    print("  الهدف / target : %s" % res["final_url"])
    print("  النتيجة / score: %d/100 (%s)" % (res["score"], res["grade"]))
    print("  حرجة %d · عالية %d · متوسطة %d · منخفضة %d · معلومات %d" %
          (c["critical"], c["high"], c["medium"], c["low"], c["info"]))
    print("  critical %d · high %d · medium %d · low %d · info %d" %
          (c["critical"], c["high"], c["medium"], c["low"], c["info"]))
    print("  التقرير / report: %s" % os.path.abspath(out))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="webvuln",
        description="WebVuln Scanner - web vulnerability scanner (headers, TLS, cookies, misconfig). "
                    "Only scan sites you own or are authorized to test.")
    ap.add_argument("--version", action="store_true", help="show version and exit")
    sub = ap.add_subparsers(dest="cmd")

    sp = sub.add_parser("scan", help="scan a website and generate an HTML report")
    sp.add_argument("url", help="target URL, e.g. https://example.com")
    sp.add_argument("-o", "--output", help="report file (default: webvuln-report.html)")
    sp.add_argument("--yes", action="store_true", help="confirm you are authorized to scan the target")
    sp.add_argument("--no-deep", action="store_true", help="skip active probes (/.git, /.env, ...)")

    up = sub.add_parser("ui", help="start the local web interface")
    up.add_argument("--host", default="127.0.0.1", help="bind host (default 127.0.0.1)")
    up.add_argument("--port", type=int, default=8000, help="port (default 8000)")

    ap_ = sub.add_parser("app", help="double-click mode: open the web interface on a free port")

    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        argv = ["app"]
    args = ap.parse_args(argv)
    if args.cmd == "app":
        serve("127.0.0.1", 0)
        return 0
    if args.version:
        print("WebVuln Scanner v%s" % VERSION)
        return 0
    if args.cmd == "scan":
        return cmd_scan(args)
    if args.cmd == "ui":
        serve(args.host, args.port)
        return 0
    ap.print_help()
    print("\nأمثلة / examples:")
    print("  python3 webvuln.py ui")
    print("  python3 webvuln.py scan https://example.com --yes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
