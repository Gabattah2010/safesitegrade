"""Website Health + Security Checkup: free scan, paid full report.

Environment variables (set in Render -> Environment, never in chat):
  STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET   from the Stripe dashboard
  LINK_FULL_REPORT   Stripe Payment Link for the one-time full report
  LINK_MONTHLY       Stripe Payment Link for the monthly re-check (optional)
  BRAND_NAME         shown on the page (default: SafeSiteGrade)
  BOOK_URL           link to the book (default: the Amazon page)
  DB_PATH            sqlite file (default: sitecheck.db)
  ADMIN_KEY          owner passphrase. Scans run with it show the FULL report (for you only).
"""
import hmac
import json
import os
import secrets
import sqlite3
import time
from collections import defaultdict

from flask import Flask, abort, jsonify, redirect, request, send_from_directory

import scanner

app = Flask(__name__, static_folder="static")
DB = os.environ.get("DB_PATH", "sitecheck.db")
TOOLS = {"google-title-preview", "image-resizer", "reseller-profit-calculator", "invoice-maker",
         "paint-calculator", "bingo-card-maker", "trip-budget-splitter", "social-post-length-checker",
         "percentage-calculator", "tip-calculator", "loan-payment-calculator", "hourly-to-salary-calculator",
         "days-between-dates", "word-counter", "password-generator", "text-case-converter",
         "mulch-calculator", "concrete-calculator", "flooring-calculator", "fence-calculator",
         "job-quote-calculator", "markup-margin-calculator", "sales-tax-calculator", "unit-price-comparison",
         "3d-print-cost-calculator", "import-landed-cost-calculator", "shipping-dimensional-weight-calculator", "product-profit-calculator", "review-request-message-maker",
         "website-first-screen-checklist", "google-business-profile-checklist"}
FREE_SHOWN = 3
RATE = defaultdict(list)  # ip -> timestamps
RATE_LIMIT = 8  # scans per hour per visitor


def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


def init():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS scans(
            id TEXT PRIMARY KEY, host TEXT, result TEXT, email TEXT,
            paid INTEGER DEFAULT 0, created REAL)""")
        c.execute("CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, created REAL)")


init()


def cfg():
    return dict(
        brand=os.environ.get("BRAND_NAME", "SafeSiteGrade"),
        book=os.environ.get("BOOK_URL", "https://www.amazon.com/dp/B0HX1KGNQ4"),
        link_full=os.environ.get("LINK_FULL_REPORT", ""),
        link_monthly=os.environ.get("LINK_MONTHLY", ""),
    )


@app.get("/")
def home():
    return send_from_directory("static", "index.html")


@app.get("/report/<sid>")
def report_page(sid):
    return send_from_directory("static", "index.html")


@app.get("/owner")
def owner_page():
    return send_from_directory("static", "owner.html")


@app.get("/paid")
def paid_page():
    return send_from_directory("static", "paid.html")


@app.get("/google1062df20b4d71ab2.html")
def google_verification():
    return "google-site-verification: google1062df20b4d71ab2.html", 200, {"Content-Type": "text/html"}


@app.get("/robots.txt")
def robots_txt():
    body = "User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /owner\nSitemap: https://safesitegrade.com/sitemap.xml\n"
    return body, 200, {"Content-Type": "text/plain"}


@app.get("/sitemap.xml")
def sitemap_xml():
    urls = ["/", "/tools"] + ["/tools/" + t for t in sorted(TOOLS)] + ["/privacy", "/terms", "/refunds"]
    items = "".join(f"<url><loc>https://safesitegrade.com{u}</loc></url>" for u in urls)
    xml = '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + items + "</urlset>"
    return xml, 200, {"Content-Type": "application/xml"}


@app.get("/tools")
def tools_index():
    return send_from_directory("static/tools", "_index.html")


@app.get("/tools/<slug>")
def tool_page(slug):
    if slug not in TOOLS:
        abort(404)
    return send_from_directory("static/tools", slug + ".html")


@app.get("/privacy")
def privacy_page():
    return send_from_directory("static", "privacy.html")


@app.get("/terms")
def terms_page():
    return send_from_directory("static", "terms.html")


@app.get("/refunds")
def refunds_page():
    return send_from_directory("static", "refunds.html")


@app.get("/api/config")
def api_config():
    c = cfg()
    return jsonify(brand=c["brand"], book=c["book"],
                   has_full=bool(c["link_full"]), has_monthly=bool(c["link_monthly"]))


def _view(row):
    res = json.loads(row["result"])
    paid = bool(row["paid"])
    fs = res["findings"]
    c = cfg()
    out = dict(id=row["id"], host=res["host"], score=res["score"], grade=res["grade"],
               total=res["total"], scanned_at=res["scanned_at"], paid=paid)
    out["findings"] = [f if (paid or i < FREE_SHOWN) else
                       dict(id=f["id"], area=f["area"], severity=f["severity"],
                            title=None, why=None, fix=None, locked=True)
                       for i, f in enumerate(fs)]
    if not paid:
        sep = "&" if "?" in c["link_full"] else "?"
        out["pay_full"] = (c["link_full"] + sep + "client_reference_id=" + row["id"]) if c["link_full"] else ""
    sep = "&" if "?" in c["link_monthly"] else "?"
    out["pay_monthly"] = (c["link_monthly"] + sep + "client_reference_id=" + row["id"]) if c["link_monthly"] else ""
    return out


@app.post("/api/scan")
def api_scan():
    ip = (request.headers.get("X-Forwarded-For", request.remote_addr) or "").split(",")[0].strip()
    now = time.time()
    admin_key = os.environ.get("ADMIN_KEY", "")
    sent = request.headers.get("X-Admin-Key", "")
    is_admin = bool(admin_key) and hmac.compare_digest(sent.encode(), admin_key.encode())
    if not is_admin:
        RATE[ip] = [t for t in RATE[ip] if now - t < 3600]
        if len(RATE[ip]) >= RATE_LIMIT:
            return jsonify(error="You have used a lot of scans this hour. Please try again later."), 429
        RATE[ip].append(now)
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip()[:200]
    if email and ("@" not in email or "." not in email.split("@")[-1]):
        email = ""
    try:
        res = scanner.run_scan(data.get("url", ""))
    except scanner.ScanError as e:
        return jsonify(error=str(e)), 400
    except Exception:
        return jsonify(error="Something went wrong scanning that site. Please try again."), 500
    sid = secrets.token_urlsafe(9)
    with db() as c:
        c.execute("INSERT INTO scans(id,host,result,email,paid,created) VALUES(?,?,?,?,?,?)",
                  (sid, res["host"], json.dumps(res), email, 1 if is_admin else 0, now))
        row = c.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
    return jsonify(_view(row))


LAST_CHECK = {}  # scan id -> last time we asked Stripe (keeps Stripe calls rare)


def _check_stripe_paid(sid):
    """Backup for the webhook: ask Stripe if this scan was paid. Never raises."""
    key = os.environ.get("STRIPE_SECRET_KEY", "")
    now = time.time()
    if not key or now - LAST_CHECK.get(sid, 0) < 15:
        return False
    if len(LAST_CHECK) > 5000:
        LAST_CHECK.clear()
    LAST_CHECK[sid] = now
    try:
        import stripe
        stripe.api_key = key
        for s in stripe.checkout.Session.list(limit=50).auto_paging_iter():
            if s.get("client_reference_id") == sid and s.get("payment_status") in ("paid", "no_payment_required"):
                with db() as c:
                    c.execute("UPDATE scans SET paid=1 WHERE id=?", (sid,))
                return True
            created = s.get("created") or 0
            if created and now - created > 7 * 86400:
                break
    except Exception:
        pass
    return False


@app.get("/api/report/<sid>")
def api_report(sid):
    with db() as c:
        row = c.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
    if not row:
        abort(404)
    if not row["paid"] and _check_stripe_paid(sid):
        with db() as c:
            row = c.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
    return jsonify(_view(row))


@app.post("/webhook/stripe")
def stripe_webhook():
    import stripe
    stripe.api_key = os.environ.get("STRIPE_SECRET_KEY", "")
    secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
    try:
        stripe.Webhook.construct_event(  # verifies the signature
            request.data, request.headers.get("Stripe-Signature", ""), secret)
        event = json.loads(request.data)  # plain dict, safe to read after verification
    except Exception:
        return "bad signature", 400
    with db() as c:
        if c.execute("SELECT 1 FROM events WHERE id=?", (event["id"],)).fetchone():
            return "ok", 200  # Stripe retries; ignore repeats
        c.execute("INSERT INTO events VALUES(?,?)", (event["id"], time.time()))
        if event["type"] == "checkout.session.completed":
            s = event["data"]["object"]
            sid = s.get("client_reference_id")
            if sid and s.get("payment_status") in ("paid", "no_payment_required"):
                c.execute("UPDATE scans SET paid=1 WHERE id=?", (sid,))
    return "ok", 200


@app.get("/healthz")
def healthz():
    return "ok"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
