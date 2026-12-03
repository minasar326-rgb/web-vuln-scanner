# 🛡 WebVuln Scanner — ماسح ثغرات الويب

أداة فحص أمني للمواقع تكتشف: هيدرز الأمان المفقودة أو الضعيفة، إعدادات HTTPS وشهادات TLS، أمان الكوكيز (Secure / HttpOnly / SameSite)، تسريب معلومات السيرفر والتقنيات، والملفات الحساسة المكشوفة، مع تقرير HTML مرتب يشرح كل نتيجة ودرجة خطورتها وطريقة إصلاحها.

> ⚠️ **تنبيه قانوني:** افحص فقط المواقع التي تملكها أو لديك إذن كتابي صريح باختبارها. الفحص بدون إذن جريمة يعاقب عليها القانون (في مصر: قانون مكافحة جرائم تقنية المعلومات 175 لسنة 2018).

![لقطة من التقرير](screenshot.png)

📄 [تقرير مثال حي ولّدته الأداة](examples/demo-report.html)

---

## 🖱️ التحميل والتشغيل بدبل كليك (أسهل طريقة)

1. نزّل النسخة المناسبة من صفحة [Releases](https://github.com/minasar326-rgb/web-vuln-scanner/releases):
   - **كالي / لينكس**: الملف `webvuln-linux`
   - **ويندوز**: الملف `webvuln-windows.exe`
2. شغّله:
   - ويندوز: دبل كليك على `webvuln-windows.exe`
   - لينكس/كالي: `chmod +x webvuln-linux` مرة واحدة، وبعدين `./webvuln-linux`
3. هيتفتحلك المتصفح على صفحة الفحص: اكتب رابط الموقع، علّم على مربع التأكيد إنك صاحب الموقع أو عندك إذن، ودوس افحص.
4. هتطلعلك درجة أمان من 100 وكل مشكلة بطريقة إصلاحها، وتنزّل التقرير.

## 🖱️ Download and double-click (easiest)

1. Download from [Releases](https://github.com/minasar326-rgb/web-vuln-scanner/releases): `webvuln-linux` (Kali/Linux) or `webvuln-windows.exe` (Windows).
2. Windows: double-click. Linux: `chmod +x webvuln-linux` once, then `./webvuln-linux`.
3. Your browser opens the scan page: enter the URL, tick the authorization box, press scan.
You get a score out of 100, each issue with its fix, and a downloadable report.
Running with no arguments starts this app mode; the CLI (`scan`, `ui`) is unchanged.

---

## المميزات

- **فحص HTTPS/TLS كامل:** إصدار TLS المتفاوض عليه، قبول الإصدارات القديمة (TLS 1.0/1.1)، الشيفرات الضعيفة (3DES/RC4/EXPORT) بالتفاوض الفعلي، الشهادات الموقعة ذاتيًا، صلاحية الشهادة وتاريخ انتهائها، وتحويل HTTP إلى HTTPS.
- **اختبار حقن فعلي (v1.2.0):** يكتشف نقاط الإدخال من روابط الصفحة والنماذج ثم يختبرها فعليًا: **XSS منعكس** بعلامة فريدة والتحقق من غياب الترميز، **حقن SQL** بالأخطاء (MySQL/PostgreSQL/SQLite/Oracle/MSSQL) مع نص الخطأ كدليل، و**تحويل مفتوح** في معاملات url/next/redirect. كل نتيجة بخطوات إعادة إنتاج جاهزة.
- **تدقيق النماذج:** نماذج POST بدون رمز CSRF، نماذج كلمات مرور عبر HTTP أو ترسل لوجهة غير مشفرة.
- **هيدرز الأمان:** HSTS، Content-Security-Policy (مع كشف `unsafe-inline`/`unsafe-eval`)، X-Frame-Options (أو frame-ancestors في CSP)، X-Content-Type-Options، Referrer-Policy، Permissions-Policy، وX-XSS-Protection المهجور.
- **أمان الكوكيز:** تحليل كل كوكي: Secure وHttpOnly وSameSite، مع ترقية الخطورة لكوكيز الجلسات تلقائيًا.
- **تسريب المعلومات:** هيدرز Server وX-Powered-By وغيرها، وبصمة نظام إدارة المحتوى من وسم generator.
- **ملفات ومسارات مكشوفة:** `/.git/HEAD` و`/.git/config`، `/.env`، `/server-status`، `/server-info`، `/phpinfo.php`، `/backup.zip`، `/db.sql`، `/web.config`، `/.svn`، `/phpmyadmin/`، `/admin`، `/actuator/env`، `/swagger.json`، `/metrics`، `/.DS_Store`، `/robots.txt`، `/crossdomain.xml`.
- **إعدادات خاطئة:** CORS متساهل (wildcard أو عكس أي Origin)، طرق HTTP خطيرة (PUT/DELETE/TRACE)، ثغرة XST، والمحتوى المختلط (Mixed Content).
- **نتائج بالدليل وخطوات إعادة الإنتاج:** كل نتيجة لها شدة ودليل فني وخطوات repro لتأكيدها يدويًا.
- **نتيجة أمان من 100 مع تقدير (A–F)** وتصنيف كل نتيجة: حرجة / عالية / متوسطة / منخفضة / معلومة.
- **واجهتان:** سطر أوامر يولّد تقرير HTML، أو واجهة ويب محلية بزر واحد — عربي (RTL) افتراضيًا مع زر English.
- **صفر مكتبات خارجية:** بايثون 3.8+ فقط. يعمل على كالي لينكس وويندوز وماك.

## التشغيل

### 1) واجهة الويب (الأسهل)

```bash
python3 webvuln.py ui
```

تفتح صفحة في المتصفح: اكتب رابط الموقع، فعّل خانة تأكيد الصلاحية، واضغط **«افحص الموقع»**. النتائج تظهر أمامك مع زر لتحميل التقرير.

### 2) سطر الأوامر

```bash
python3 webvuln.py scan https://example.com --yes
```

كل الخيارات:

| الأمر / الخيار | الوظيفة |
|---|---|
| `scan <url>` | فحص موقع وتوليد تقرير HTML |
| `-o, --output FILE` | اسم ملف التقرير (افتراضي: `webvuln-report.html`) |
| `--yes` | تأكيد أنك مخوّل بفحص الهدف (مطلوب للتشغيل غير التفاعلي) |
| `--no-deep` | تخطي الفحص النشط للملفات المكشوفة (`/.git`، `/.env`...) |
| `ui` | تشغيل واجهة الويب المحلية |
| `--host` / `--port` | عنوان ومنفذ الواجهة (افتراضي `127.0.0.1:8000`) |
| `--version` | إظهار الإصدار |

## جرّب على موقع تدريبي آمن

الريبو يحتوي `demo_vulnerable_site.py` — موقع محلي مليء بالثغرات عمدًا للتدريب:

```bash
python3 demo_vulnerable_site.py 8080 &
python3 webvuln.py scan http://127.0.0.1:8080 --yes
```

النتيجة المتوقعة: ثغرات حرجة (`.git` و`.env` مكشوفان) وعالية ومتوسطة — تقرير كامل بكل الفئات.

## فهم النتائج

| الدرجة | المعنى |
|---|---|
| 🔴 حرجة | تسريب مباشر لبيانات أو كود — أصلحها فورًا |
| 🟠 عالية | تسمح بهجوم حقيقي (سرقة جلسات، HTTP مكشوف...) |
| 🟡 متوسطة | تضعف الدفاعات وتحتاج إصلاحًا قريبًا |
| 🔵 منخفضة | تحسينات أمنية مستحسنة |
| ⚪ معلومة | ملاحظة تستحق المراجعة |

كل نتيجة في التقرير تأتي مع: شرح الخطر، الدليل من رد السيرفر، وخطوات الإصلاح بالعربي والإنجليزي.

---
---

# 🛡 WebVuln Scanner (English)

A zero-dependency website security scanner: missing/weak security headers, HTTPS/TLS configuration, cookie security (Secure/HttpOnly/SameSite), server/tech information disclosure, exposed sensitive files, and common misconfigurations — with a polished bilingual HTML report where every finding has a severity, evidence, and a concrete fix.

> ⚠️ **Legal:** only scan websites you own or have explicit written permission to test. Unauthorized scanning is a crime.

## Features

- Full HTTPS/TLS audit: negotiated version, legacy TLS 1.0/1.1 acceptance, weak-cipher handshake testing (3DES/RC4/EXPORT), self-signed certificate detection, certificate validity and expiry, HTTP→HTTPS redirect.
- **Active injection testing (v1.2.0):** discovers input points from links and forms, then actually tests them: **reflected XSS** with a unique canary and encoding verification, **error-based SQLi** (MySQL/PostgreSQL/SQLite/Oracle/MSSQL) with the matched database error as evidence, and **open redirects** on url/next/redirect-style parameters. Every finding ships with reproduction steps.
- **Form auditing:** POST forms without CSRF tokens, password forms over HTTP or posting to cleartext endpoints.
- Security headers: HSTS (incl. short max-age), CSP (incl. `unsafe-inline`/`unsafe-eval` weakening), X-Frame-Options (or CSP frame-ancestors), X-Content-Type-Options, Referrer-Policy, Permissions-Policy, deprecated X-XSS-Protection.
- Cookie security: per-cookie Secure/HttpOnly/SameSite analysis with automatic severity upgrade for session cookies.
- Information disclosure: Server, X-Powered-By and friends, CMS generator fingerprint.
- Exposed files and paths: `/.git/HEAD` and `/.git/config`, `/.env`, `/server-status`, `/server-info`, `/phpinfo.php`, `/backup.zip`, `/db.sql`, `/web.config`, `/.svn`, `/phpmyadmin/`, `/admin`, `/actuator/env`, `/swagger.json`, `/metrics`, `/.DS_Store`, `/robots.txt`, `/crossdomain.xml`.
- Misconfigurations: permissive CORS (wildcard or reflected origin), dangerous HTTP methods, XST via TRACE, mixed content.
- Evidence-based findings: every result carries a severity, technical evidence, and ready repro steps.
- Security score out of 100 with a letter grade (A–F).
- Two interfaces: CLI that emits an HTML report, or a one-button local web UI — Arabic RTL by default with an English toggle.
- Python 3.8+ standard library only. Runs on Kali Linux, Windows, macOS.

## Usage

```bash
python3 webvuln.py ui                              # local web interface
python3 webvuln.py scan https://example.com --yes  # CLI → webvuln-report.html
```

| Command / option | Purpose |
|---|---|
| `scan <url>` | scan a site and generate an HTML report |
| `-o, --output FILE` | report filename (default `webvuln-report.html`) |
| `--yes` | confirm you are authorized to scan the target |
| `--no-deep` | skip active probes for exposed files |
| `ui [--host H] [--port P]` | start the local web UI (default `127.0.0.1:8000`) |

## Safe practice target

```bash
python3 demo_vulnerable_site.py 8080 &
python3 webvuln.py scan http://127.0.0.1:8080 --yes
```

## License

MIT — see [LICENSE](LICENSE).
