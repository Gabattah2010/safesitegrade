"""Website Health + Security Checkup scanner.

Looks at a site only from the outside, like a visitor would. It is guidance,
not a guarantee that a site is safe.
"""
import ipaddress
import re
import socket
import time
from urllib.parse import urlparse, urljoin

import requests
from bs4 import BeautifulSoup

try:
    import dns.resolver
except Exception:  # dnspython missing: email checks are skipped
    dns = None

UA = "SiteCheckBot/1.0 (free website checkup)"
TIMEOUT = 10
MAX_BYTES = 1_500_000


NOTE = " (If your site is on Wix, Squarespace, GitHub Pages or a similar builder, you may not be able to change this yourself. Ask your host or builder.)"


HEADERS = {
    "hsts": ("Strict-Transport-Security", "max-age=31536000"),
    "csp": ("Content-Security-Policy-Report-Only", "default-src 'self'"),
    "xfo": ("X-Frame-Options", "SAMEORIGIN"),
    "xcto": ("X-Content-Type-Options", "nosniff"),
    "refpol": ("Referrer-Policy", "strict-origin-when-cross-origin"),
}


def _header_guide(fid):
    name, val = HEADERS[fid]
    extra = ""
    if fid == "csp":
        extra = ("\nThis is the safe 'report-only' version: it watches and reports but cannot break your site. "
                 "Tightening it later takes a developer.")
    if fid == "hsts":
        extra = "\nIn Cloudflare you can also turn this on at SSL/TLS > Edge Certificates > HSTS."
    return (f"Add this header to your site:  {name}: {val}{extra}\n"
            "How, depending on where your site lives:\n"
            "- Normal web hosting with cPanel (Apache): open the file named .htaccess and add the line:  "
            f"Header always set {name} \"{val}\"\n"
            "- GitHub Pages or any host that will not let you add headers: put a free Cloudflare account in front of "
            "your site (Cloudflare.com > Add a site > change the nameservers at your domain company), then go to "
            f"Rules > Transform Rules > Modify Response Header > Set static, and add {name} with the value {val}.\n"
            "- Wix, Squarespace, Shopify: these platforms do not allow it. You can safely skip this item.")


def better_fix(f, apex):
    fid = f["id"]
    if fid in HEADERS:
        return _header_guide(fid)
    if fid == "dmarc":
        return ("This takes about 5 minutes.\n"
                "1. Log in to the company that manages your domain's DNS (usually where you bought the domain: "
                "Namecheap, GoDaddy, Cloudflare...).\n"
                "2. Open the DNS settings (Namecheap calls it 'Advanced DNS').\n"
                "3. Add a new TXT record with Host/Name:  _dmarc   (some companies want the full name _dmarc." + apex + ")\n"
                "   and Value:  v=DMARC1; p=none\n"
                "4. Save. It can take from a few minutes up to an hour to show. Then scan again.\n"
                "Later you can add  rua=mailto:you@" + apex + "  to get reports, and move p=none to p=quarantine once you are sure your real emails pass.")
    if fid == "spf":
        return ("This only matters if you send email from your domain. It takes about 5 minutes.\n"
                "1. Find out who sends your email (Google Workspace, Microsoft 365, Namecheap Private Email, your host...).\n"
                "2. In your domain's DNS settings add ONE TXT record with Host/Name:  @  and the value your email provider gives. Common ones:\n"
                "   Google Workspace:  v=spf1 include:_spf.google.com ~all\n"
                "   Microsoft 365:  v=spf1 include:spf.protection.outlook.com ~all\n"
                "   Namecheap Private Email:  v=spf1 include:spf.privateemail.com ~all\n"
                "3. If you use more than one sender, they go in the SAME record, not in two records. Check your provider's help page to be sure.\n"
                "4. Save, wait up to an hour, and scan again.")
    return f["fix"]


class ScanError(Exception):
    pass


def normalize(raw):
    raw = (raw or "").strip()
    if not raw or len(raw) > 253:
        raise ScanError("Please type a website address, like example.com")
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    p = urlparse(raw)
    if not p.hostname or "." not in p.hostname:
        raise ScanError("That does not look like a website address.")
    if p.port not in (None, 80, 443):
        raise ScanError("Only normal website addresses are supported.")
    return p.hostname.lower(), p


def _is_public(host):
    """Block private/internal addresses so the scanner cannot be aimed inside our network."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise ScanError("We could not find that website. Check the spelling.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            raise ScanError("That address cannot be scanned.")
    return True


def _get(url, allow_redirects=True, hops=5):
    """GET with manual redirect following so every hop is checked for private IPs."""
    sess = requests.Session()
    sess.headers["User-Agent"] = UA
    cur = url
    for _ in range(hops + 1):
        host = urlparse(cur).hostname
        _is_public(host)
        r = sess.get(cur, timeout=TIMEOUT, allow_redirects=False, stream=True)
        if allow_redirects and r.is_redirect and r.headers.get("Location"):
            cur = urljoin(cur, r.headers["Location"])
            r.close()
            if not cur.lower().startswith(("http://", "https://")):
                raise ScanError("Odd redirect.")
            continue
        body = b""
        for chunk in r.iter_content(65536):
            body += chunk
            if len(body) > MAX_BYTES:
                break
        r._content = body
        r.final_url = cur
        return r
    raise ScanError("Too many redirects.")


def _txt(host, prefix=""):
    """Return list of TXT strings, [] if the record truly does not exist, None if we could not tell."""
    if dns is None:
        return None
    try:
        ans = dns.resolver.resolve(prefix + host, "TXT", lifetime=4)
        return [b"".join(r.strings).decode("utf-8", "ignore") for r in ans]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception:
        return None  # timeout / network problem: do not guess


def run_scan(raw):
    host, p = normalize(raw)
    _is_public(host)
    findings = []  # dicts: id, area, severity (high/med/low), title, why, fix

    def add(fid, area, sev, title, why, fix):
        findings.append(dict(id=fid, area=area, severity=sev, title=title, why=why, fix=fix))

    # --- HTTPS ---
    t0 = time.time()
    try:
        r = _get("https://" + host + "/")
    except ScanError:
        raise
    except requests.exceptions.SSLError:
        add("https_cert", "Security", "high", "Your site's security certificate has a problem",
            "Visitors may see a scary warning, and information they send is not protected.",
            "Ask your hosting company to install or renew a free SSL certificate (Let's Encrypt).")
        try:
            r = _get("http://" + host + "/")
        except Exception:
            raise ScanError("We could not open that website.")
    except Exception:
        try:
            r = _get("http://" + host + "/")
            add("no_https", "Security", "high", "Your site does not use the secure lock (HTTPS)",
                "Browsers mark it 'Not secure', and anything visitors type can be read in transit.",
                "Turn on HTTPS / SSL in your hosting control panel, then redirect all pages to https.")
        except Exception:
            raise ScanError("We could not open that website.")
    elapsed = time.time() - t0
    final = getattr(r, "final_url", "https://" + host)
    is_https = final.lower().startswith("https://")

    if is_https:
        try:
            rr = _get("http://" + host + "/", allow_redirects=False)
            loc = rr.headers.get("Location", "")
            if not (rr.is_redirect and loc.lower().startswith("https://")):
                add("no_redirect", "Security", "med", "The non-secure version of your site does not redirect to the secure one",
                    "People who type the plain address can land on the unprotected version.",
                    "Add a rule that sends all http:// visits to https:// (your host usually has a 'Force HTTPS' switch).")
        except Exception:
            pass

    h = {k.lower(): v for k, v in r.headers.items()}
    if is_https and "strict-transport-security" not in h:
        add("hsts", "Security", "low", "Missing HSTS setting",
            "Tells browsers to always use the secure version. Without it, downgrade tricks are easier.",
            "Add the header Strict-Transport-Security: max-age=31536000 (ask your host or developer).")
    if "content-security-policy" not in h:
        add("csp", "Security", "low", "Missing Content-Security-Policy",
            "This setting limits what scripts can run on your pages, which makes some attacks harder.",
            "Add a Content-Security-Policy header. Start in report-only mode so nothing breaks.")
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        add("xfo", "Security", "low", "Your pages can be shown inside someone else's page",
            "Attackers can trick visitors into clicking hidden buttons ('clickjacking').",
            "Add the header X-Frame-Options: SAMEORIGIN.")
    if "x-content-type-options" not in h:
        add("xcto", "Security", "low", "Missing X-Content-Type-Options",
            "Stops browsers from guessing file types, which closes a small risk.",
            "Add the header X-Content-Type-Options: nosniff.")
    if "referrer-policy" not in h:
        add("refpol", "Security", "low", "Missing Referrer-Policy",
            "Controls how much of your page address is shared when visitors click away.",
            "Add the header Referrer-Policy: strict-origin-when-cross-origin.")
    if "server" in h and re.search(r"\d+\.\d+", h["server"]):
        add("server_ver", "Security", "low", "Your server tells the world its exact software version",
            "That helps attackers look up known weaknesses for your version.",
            "Ask your host to hide version numbers (for Apache: ServerTokens Prod).")
    if "x-powered-by" in h:
        add("powered", "Security", "low", "Your site announces what it is built with",
            "Extra information that is not needed by visitors.", "Remove the X-Powered-By header.")

    # --- page content ---
    ctype = h.get("content-type", "")
    soup = BeautifulSoup(r.content, "html.parser") if "html" in ctype or r.content[:20].lstrip().startswith(b"<") else None
    if soup is None:
        raise ScanError("That address did not return a normal web page.")

    title = (soup.title.string or "").strip() if soup.title and soup.title.string else ""
    if not title:
        add("title", "Search", "high", "Your home page has no title",
            "The title is the blue headline people see in Google. Without it, you lose clicks.",
            "Add a <title> of about 50-60 characters with your business and what you do.")
    elif len(title) < 15 or len(title) > 65:
        add("title_len", "Search", "low", "Your page title is too short or too long",
            "Google cuts long titles off and short ones waste space.",
            "Rewrite the title to about 30-60 characters.")

    md = soup.find("meta", attrs={"name": re.compile("^description$", re.I)})
    desc = (md.get("content") or "").strip() if md else ""
    if not desc:
        add("meta_desc", "Search", "high", "Your home page has no description",
            "This is the grey text under your title in Google. A good one gets more people to click.",
            "Add a meta description of about 120-155 characters.")

    h1s = soup.find_all("h1")
    if len(h1s) == 0:
        add("h1_none", "Search", "med", "Your home page has no main heading (H1)",
            "Google uses the main heading to understand what the page is about.",
            "Give the page one clear H1 heading that says what you do and where.")
    elif len(h1s) > 1:
        add("h1_many", "Search", "low", "Your home page has more than one main heading (H1)",
            "It muddies what the page is about.", "Keep one H1 and make the others H2.")

    if not soup.find("meta", attrs={"name": re.compile("^viewport$", re.I)}):
        add("viewport", "Mobile", "high", "Your site may not display properly on phones",
            "Most visitors are on phones. Google ranks mobile-friendly sites higher.",
            "Add <meta name='viewport' content='width=device-width, initial-scale=1'> to the page head.")

    imgs = soup.find_all("img")
    noalt = [i for i in imgs if not (i.get("alt") or "").strip()]
    if imgs and len(noalt) / len(imgs) > 0.3:
        add("alt", "Search", "med", f"{len(noalt)} of {len(imgs)} images have no description (alt text)",
            "Alt text helps search engines and visitors who use screen readers.",
            "Add short alt text to each image that describes it.")

    if not soup.find("link", attrs={"rel": "canonical"}):
        add("canonical", "Search", "low", "No canonical link on the home page",
            "Helps Google pick the main version of your page when it has several addresses.",
            "Add <link rel='canonical' href='https://yourdomain.com/'>.")

    if is_https:
        mixed = [t for t in soup.find_all(["script", "img", "link", "iframe"])
                 if str(t.get("src") or t.get("href") or "").lower().startswith("http://")]
        if mixed:
            add("mixed", "Security", "med", "Some parts of your secure page load over an insecure link",
                "Browsers may block them or show a warning, and attackers can tamper with them.",
                "Change every http:// link in your page to https://.")

    if elapsed > 3:
        add("slow", "Speed", "med", f"Your home page was slow to respond ({elapsed:.1f} seconds)",
            "Slow pages lose visitors and rank lower.",
            "Compress images, turn on caching, or ask your host about faster hosting.")
    if len(r.content) > 1_000_000:
        add("heavy", "Speed", "low", "Your home page is very large",
            "Big pages load slowly on phones.", "Compress images and remove unused scripts.")

    # --- robots / sitemap ---
    base = f"{'https' if is_https else 'http'}://{host}"
    for path, fid, title_, fix_ in (
        ("/robots.txt", "robots", "No robots.txt file", "Add a simple robots.txt file that points to your sitemap."),
        ("/sitemap.xml", "sitemap", "No sitemap.xml file", "Create a sitemap.xml so Google can find all your pages."),
    ):
        try:
            rr = _get(base + path)
            if rr.status_code >= 400:
                add(fid, "Search", "low", title_, "Helps Google find and understand your pages.", fix_)
        except Exception:
            pass

    # --- email protection (stops others sending fake emails as you) ---
    apex = host[4:] if host.startswith("www.") else host
    is_ip = re.match(r"^[\d.]+$", apex) is not None
    if dns is not None and not is_ip:
        spf_all = _txt(apex)
        dmarc_all = _txt(apex, "_dmarc.")
        if spf_all is not None and not any(t.lower().startswith("v=spf1") for t in spf_all):
            add("spf", "Email", "med", "No SPF record for your email",
                "If you send email from this domain, scammers can more easily send fake emails that look like they came from you.",
                "Add an SPF TXT record at your domain provider (your email provider lists the exact text).")
        if dmarc_all is not None and not any(t.lower().startswith("v=dmarc1") for t in dmarc_all):
            add("dmarc", "Email", "med", "No DMARC record for your email",
                "DMARC tells inbox providers what to do with fake emails pretending to be you.",
                "Add a TXT record at _dmarc.yourdomain.com starting with v=DMARC1; p=none; then tighten it later.")

    for f in findings:
        f["fix"] = better_fix(f, apex)
        if f["id"] in ("server_ver", "powered"):
            f["fix"] += NOTE

    order = {"high": 0, "med": 1, "low": 2}
    findings.sort(key=lambda f: order[f["severity"]])
    penalty = {"high": 15, "med": 8, "low": 3}
    score = max(0, 100 - sum(penalty[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"
    return dict(host=host, score=score, grade=grade, total=len(findings), findings=findings,
                scanned_at=time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()))
