#!/usr/bin/env python3
"""
Paplikon OSINT Framework v7.1 — Engineered by Alikhan Alikhanli
"""

import argparse
import asyncio
import hashlib
import html
import inspect
import ipaddress
import os
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin

import requests
import urllib3
from colorama import Fore, Style, init

try:
    import aiohttp
except ImportError:
    aiohttp = None

try:
    import aiodns
except ImportError:
    aiodns = None

try:
    import uvloop
except ImportError:
    uvloop = None

try:
    import orjson

    def json_dumps(obj):
        return orjson.dumps(obj, option=orjson.OPT_INDENT_2).decode("utf-8")
except ImportError:
    import json

    def json_dumps(obj):
        return json.dumps(obj, indent=2, ensure_ascii=False)

try:
    import tldextract
except ImportError:
    tldextract = None

try:
    from packaging import version as pkg_version
except ImportError:
    pkg_version = None

try:
    from rich.console import Console
    from rich.progress import Progress, BarColumn, TextColumn, TimeElapsedColumn, MofNCompleteColumn
    RICH_CONSOLE = Console()
except ImportError:
    Progress = None
    RICH_CONSOLE = None

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
init(autoreset=True)

UA = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )
}

AMBIENT_COLORS = [
    Fore.RED, Fore.GREEN, Fore.YELLOW, Fore.CYAN, Fore.MAGENTA,
    Fore.LIGHTRED_EX, Fore.LIGHTGREEN_EX, Fore.LIGHTCYAN_EX, Fore.LIGHTMAGENTA_EX,
]

PAPLIKON_BANNER = r"""
██████╗  █████╗ ██████╗ ██╗     ██╗██╗  ██╗ ██████╗ ███╗   ██╗
██╔══██╗██╔══██╗██╔══██╗██║     ██║██║ ██╔╝██╔═══██╗████╗  ██║
██████╔╝███████║██████╔╝██║     ██║█████╔╝ ██║   ██║██╔██╗ ██║
██╔═══╝ ██╔══██║██╔═══╝ ██║     ██║██╔═██╗ ██║   ██║██║╚██╗██║
██║     ██║  ██║██║     ███████╗██║██║  ██╗╚██████╔╝██║ ╚████║
╚═╝     ╚═╝  ╚═╝╚═╝     ╚══════╝╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝
"""

CF_IPV4_LIST = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "199.60.103.0/24",
]
CF_IPV6_LIST = [
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
]

EXCLUDED_ORIGIN_ASNS = (
    "AS15169", "AS396982", "AS8075", "AS16509", "AS14618",
    "AS13335", "AS209242", "AS54113", "AS30148", "AS26496", "AS46606", "AS749",
)

SUBDOMAIN_WORDLIST_PATHS = [
    Path("/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt"),
]
SUBDOMAIN_WORDLIST_DIRS = [Path("/usr/share/wordlists/dirb/common.txt")]
FULL_PATH_WORDLIST_CANDIDATES = [
    Path("/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt"),
    Path("/usr/share/wordlists/dirb/common.txt"),
]

CATEGORIZED_PATHS = {
    "common": [
        "admin/", "dashboard/", "panel/", "login/", "portal/", "control/", "manager/",
        "cpanel", "webmail", "phpmyadmin", "adminer.php", "backup.zip", "backup.sql",
        ".git/HEAD", ".env", ".htaccess", "wp-config.php", "wp-config.php.bak",
    ],
    "api": [
        "api/", "api/v1/", "api/v2/", "graphql", "swagger/", "swagger.json",
        "swagger-ui.html", "openapi.json", "api-docs/", ".well-known/openapi.json",
    ],
    "dev_stage": [
        "dev/", "test/", "staging/", "beta/", "development/", "preview/",
        "old/", "debug", "console", "_profiler",
    ],
    "wordpress": [
        "wp-admin/", "wp-login.php", "wp-json/", "wp-content/",
        "wp-content/uploads/", "wp-content/debug.log", "wp-includes/", "readme.html",
    ],
    "public_info": [
        "robots.txt", "sitemap.xml", "sitemap_index.xml",
        ".well-known/security.txt", "humans.txt", "manifest.json",
    ],
}

TECH_EXTRA_PATHS = {
    "WordPress": ["wp-json/wp/v2/users", "wp-admin/admin-ajax.php", "xmlrpc.php"],
    "PHP": ["phpinfo.php", "info.php", "config.php", "composer.json"],
    "Nginx": ["nginx_status", "stub_status", "nginx.conf"],
    "Apache": ["server-status", "server-info", ".htpasswd"],
    "Laravel": [".env.example", "storage/logs/laravel.log"],
}

FAST_CORE_PATHS = list(dict.fromkeys(
    CATEGORIZED_PATHS["common"]
    + CATEGORIZED_PATHS["api"]
    + CATEGORIZED_PATHS["dev_stage"]
    + CATEGORIZED_PATHS["public_info"]
    + ["wp-login.php", "wp-admin/", "wp-json/"]
))

TECH_SIGNATURES = [
    ("Cloudflare", "CDN/WAF", r"cloudflare|cf-ray", None),
    ("Fastly", "CDN", r"x-served-by.*cache-|fastly", None),
    ("Vercel", "PaaS", r"x-vercel-id|\.vercel\.app|vercel\.com", None),
    ("Nginx", "Web Server", r"\bnginx(?:/([\d.]+))?\b", "nginx"),
    ("Apache", "Web Server", r"\bapache(?:/([\d.]+))?\b", "apache"),
    ("LiteSpeed", "Web Server", r"\blitespeed(?:/([\d.]+))?\b", "litespeed"),
    ("Microsoft IIS", "Web Server", r"\bmicrosoft-iis(?:/([\d.]+))?\b", "microsoft-iis"),
    ("Next.js", "Framework", r"next\.js(?:\s+v?([\d.]+))?|/_next/|__NEXT_DATA__", "next"),
    ("React", "Frontend", r"react(?:-dom)?(?:\.production)?(?:\.min)?\.js|__REACT|data-reactroot", "react"),
    ("Vue.js", "Frontend", r"vue(?:\.global)?(?:\.runtime)?(?:\.min)?\.js|data-v-", "vue"),
    ("Angular", "Frontend", r"ng-version=[\"']?([\d.]+)|angular(?:\.min)?\.js", "angular"),
    ("jQuery", "JS Library", r"jquery(?:-[\d.]+)?(?:\.min)?\.js", "jquery"),
    ("Laravel", "Backend", r"laravel_session|XSRF-TOKEN|csrf-token", "laravel"),
    ("Django", "Backend", r"csrftoken|__admin_media_prefix__|django", "django"),
    ("PHP", "Language/Runtime", r"x-powered-by:\s*php(?:/([\d.]+))?|\.php(?:[?\"']|$)", "php"),
    ("WordPress", "CMS", r"wp-content/|wp-includes/|wordpress", "wordpress"),
    ("HSTS", "Security Header", r"strict-transport-security", None),
    ("CSP", "Security Header", r"content-security-policy", None),
]

DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
WP_PLUGIN_RE = re.compile(r"wp-content/plugins/([a-zA-Z0-9_-]+)/[^\"'\s]*\?ver=([0-9][0-9.]*)", re.I)
WP_PLUGIN_NAME_RE = re.compile(r"wp-content/plugins/([a-zA-Z0-9_-]+)/", re.I)
WP_THEME_RE = re.compile(r"wp-content/themes/([a-zA-Z0-9_-]+)/[^\"'\s]*\?ver=([0-9][0-9.]*)", re.I)
WP_THEME_NAME_RE = re.compile(r"wp-content/themes/([a-zA-Z0-9_-]+)/", re.I)
WP_CORE_VER_RE = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s+([0-9][0-9.]*)', re.I)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

CACHE_DIR = Path("/tmp/paplikon_cache")
CACHE_TTL = 900
KEV_CACHE_TTL = 86400
VERBOSE = False

# CVE lookup: OSV ecosystems for libraries, NVD CPE for servers/CMS
OSV_ECOSYSTEMS = {
    "jquery": ("npm", "jquery"),
    "react": ("npm", "react"),
    "vue": ("npm", "vue"),
    "angular": ("npm", "@angular/core"),
    "next": ("npm", "next"),
    "django": ("PyPI", "Django"),
    "laravel": ("Packagist", "laravel/framework"),
}
NVD_CPE = {
    "nginx": ("f5", "nginx"),
    "apache": ("apache", "http_server"),
    "php": ("php", "php"),
    "wordpress": ("wordpress", "wordpress"),
    "litespeed": ("litespeedtech", "litespeed_web_server"),
}
VERSION_RE = re.compile(r"^\d+(?:\.\d+){0,3}$")


def is_valid_dns_label(label):
    if not label:
        return False
    s = str(label).strip().lower()
    if len(s) > 63 or s.startswith("-") or s.endswith("-"):
        return False
    if "--" in s and not s.startswith("xn--"):
        return False
    return bool(DNS_LABEL_RE.match(s))


def is_valid_hostname(host, domain=None):
    if not host:
        return False
    h = str(host).strip().lstrip("*.").rstrip(".").lower()
    if not h or len(h) > 253 or " " in h or "/" in h or "\\" in h:
        return False
    parts = h.split(".")
    if len(parts) < 2:
        return False
    if not all(is_valid_dns_label(p) for p in parts):
        return False
    if domain and not (h == domain or h.endswith("." + domain)):
        return False
    return True


def vprint(*args, **kwargs):
    if VERBOSE:
        print(*args, **kwargs)


def cache_get(key, ttl=CACHE_TTL):
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        h = hashlib.sha256(key.encode("utf-8")).hexdigest()
        fp = CACHE_DIR / f"{h}.json"
        if fp.exists() and (time.time() - fp.stat().st_mtime) < ttl:
            import json as _json
            return _json.loads(fp.read_text(encoding="utf-8"))
    except Exception:
        pass
    return None


def cache_set(key, val):
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        h = hashlib.sha256(key.encode("utf-8")).hexdigest()
        fp = CACHE_DIR / f"{h}.json"
        fp.write_text(json_dumps(val), encoding="utf-8")
    except Exception:
        pass


def banner():
    color = random.choice(AMBIENT_COLORS)
    print(color + Style.BRIGHT + PAPLIKON_BANNER.rstrip("\n") + Style.RESET_ALL)
    print(Fore.LIGHTBLACK_EX + "    Paplikon OSINT Framework — Engineered by Alikhan Alikhanli\n")


def require_async_engine():
    if aiohttp is None:
        print(Fore.RED + Style.BRIGHT + "[X] aiohttp is required.")
        print(Fore.RED + "    Install: pip install 'aiohttp[speedups]' aiodns --break-system-packages")
        sys.exit(1)
    try:
        import dns.resolver  # noqa: F401
    except ImportError:
        print(Fore.RED + Style.BRIGHT + "[X] dnspython is required for DNS audits.")
        print(Fore.RED + "    Install: pip install dnspython --break-system-packages")
        sys.exit(1)


def registrable_domain(domain):
    if tldextract:
        ext = tldextract.extract(domain)
        return ".".join(p for p in (ext.domain, ext.suffix) if p) or domain
    parts = domain.lower().rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def load_scope(scope_file):
    """Load scope rules with explicit semantics:
    - example.com       -> exact host only
    - *.example.com     -> any subdomain of example.com (not the apex itself)
    - api.example.com   -> exact host only
    """
    p = Path(scope_file)
    if not p.exists():
        print(Fore.RED + f"[X] Scope file not found: {scope_file}")
        sys.exit(1)
    exact = set()
    wildcards = set()  # base domains for *.base
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*."):
            base = line[2:].rstrip(".")
            if base:
                wildcards.add(base)
        else:
            exact.add(line.rstrip("."))
    return {"exact": exact, "wildcards": wildcards}


def domain_in_scope(domain, scope_set):
    """Check host against structured scope rules from load_scope()."""
    if not scope_set:
        return True
    d = domain.lower().rstrip(".")
    exact = scope_set.get("exact") or set()
    wildcards = scope_set.get("wildcards") or set()

    if d in exact:
        return True
    for base in wildcards:
        # *.example.com matches foo.example.com, a.b.example.com — not example.com itself
        if d != base and d.endswith("." + base):
            return True
    return False


def load_cf_ranges():
    cached = cache_get("cf_ranges72", ttl=KEV_CACHE_TTL)
    if isinstance(cached, dict) and cached.get("v4") and cached.get("v6"):
        try:
            return ([ipaddress.ip_network(n) for n in cached["v4"]],
                    [ipaddress.ip_network(n) for n in cached["v6"]])
        except ValueError:
            pass

    def _fetch(url, static):
        nets = []
        try:
            txt = requests.get(url, timeout=4).text.split()
            nets = [ipaddress.ip_network(n.strip()) for n in txt if n.strip()]
        except Exception:
            pass
        for n in static:
            net = ipaddress.ip_network(n)
            if net not in nets:
                nets.append(net)
        return nets

    v4 = _fetch("https://www.cloudflare.com/ips-v4", CF_IPV4_LIST)
    v6 = _fetch("https://www.cloudflare.com/ips-v6", CF_IPV6_LIST)
    cache_set("cf_ranges72", {"v4": [str(n) for n in v4], "v6": [str(n) for n in v6]})
    return v4, v6


def is_cf_ip(ip_str, cf_nets):
    v4_nets, v6_nets = cf_nets
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if addr.version == 4:
        return any(addr in n for n in v4_nets)
    if addr.version == 6:
        return any(addr in n for n in v6_nets)
    return False


def is_excluded_origin_asn(asn_str):
    low = (asn_str or "").upper()
    return (
        any(code in low for code in EXCLUDED_ORIGIN_ASNS)
        or "CLOUDFLARE" in low
        or "GOOGLE" in low
        or "DEPARTMENT OF DEFENSE" in low
    )


def is_public_ipv4(ip_str):
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        if addr.version != 4 or addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_multicast:
            return False
        if addr in ipaddress.ip_network("11.0.0.0/8"):
            return False
        return True
    except ValueError:
        return False


def get_json(url, timeout=6, **kw):
    try:
        r = requests.get(url, headers=UA, timeout=timeout, **kw)
        if r.status_code == 200:
            return r.json()
    except Exception as e:
        vprint(Fore.LIGHTBLACK_EX + f"    [!] JSON error ({url}): {e}")
    return None


def post_json(url, payload, timeout=6, **kw):
    try:
        r = requests.post(url, json=payload, headers=UA, timeout=timeout, **kw)
        if r.status_code == 200:
            return r.json()
    except Exception as e:
        vprint(Fore.LIGHTBLACK_EX + f"    [!] POST error ({url}): {e}")
    return None


def get_text(url, timeout=6, **kw):
    try:
        r = requests.get(url, headers=UA, timeout=timeout, **kw)
        if r.status_code == 200:
            return r.text
    except Exception:
        pass
    return None


# ====================== DNS, EMAIL & TLS AUDIT ======================
def sync_dns_records(domain, rtype):
    if not is_valid_hostname(domain):
        return []
    import dns.resolver as dnspy
    r = dnspy.Resolver()
    r.nameservers = ["1.1.1.1", "8.8.8.8"]
    r.timeout, r.lifetime = 1.2, 1.8
    try:
        ans = r.resolve(domain, rtype)
        if rtype == "MX":
            return [m.exchange.to_text().rstrip(".") for m in ans]
        if rtype == "NS":
            return [n.target.to_text().rstrip(".") for n in ans]
        if rtype in ("TXT", "CAA"):
            return [t.to_text().strip('"') for t in ans]
        return [a.to_text() for a in ans]
    except Exception:
        return []


def audit_dns_email(domain):
    root = registrable_domain(domain)
    mx = sync_dns_records(root, "MX")
    ns = sync_dns_records(root, "NS")
    txt = sync_dns_records(root, "TXT")
    dmarc_txt = sync_dns_records(f"_dmarc.{root}", "TXT")
    caa = sync_dns_records(root, "CAA")

    spf = next((t for t in txt if "v=spf1" in t.lower()), None)
    dmarc = next((t for t in dmarc_txt if "v=dmarc1" in t.lower()), None)
    issues = []
    if not spf:
        issues.append("SPF record missing")
    elif "+all" in spf.lower():
        issues.append("Permissive SPF (+all)")
    if not dmarc:
        issues.append("DMARC record missing")
    elif "p=none" in dmarc.lower():
        issues.append("DMARC policy is p=none (monitoring only)")
    if not caa:
        issues.append("CAA record missing")

    return {"mx": mx, "ns": ns, "spf": spf, "dmarc": dmarc, "caa": caa, "issues": issues}


def _extract_name_parts(rdn_seq):
    out = []
    for rdn in rdn_seq or ():
        for k, v in rdn:
            out.append(f"{k}={v}")
    return ", ".join(out)


def _parse_der_cert(der):
    """Parse a DER certificate with `cryptography` (returns None if unavailable)."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
    except ImportError:
        return None
    try:
        cert = x509.load_der_x509_certificate(der)
        cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        cn = cn_attrs[0].value if cn_attrs else None
        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = list(san_ext.value.get_values_for_type(x509.DNSName))
        except Exception:
            sans = []
        not_after = getattr(cert, "not_valid_after_utc", None)
        if not_after is None:
            not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
        return {
            "cn": cn or (sans[0] if sans else None),
            "sans": sans[:12],
            "issuer": cert.issuer.rfc4514_string() or None,
            "expires_in_days": (not_after - datetime.now(timezone.utc)).days,
        }
    except Exception:
        return None


def _tls_verified_fallback(host):
    """Fallback when `cryptography` is missing: stdlib read on a verified connection."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=2.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
        cn = None
        for rdn in cert.get("subject", ()):
            for k, v in rdn:
                if k == "commonName":
                    cn = v
        sans = [v for t, v in cert.get("subjectAltName", ()) if t == "DNS"]
        issuer = _extract_name_parts(cert.get("issuer")) or None
        exp = None
        if cert.get("notAfter"):
            exp = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
        return {"cn": cn or (sans[0] if sans else None), "sans": sans[:12],
                "issuer": issuer, "expires_in_days": exp}
    except Exception:
        return None


def audit_tls(host):
    empty = {"version": "N/A", "cn": "N/A", "sans": [], "issuer": "N/A", "expires_in_days": None}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, 443), timeout=2.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                proto = ssock.version()
                der = ssock.getpeercert(binary_form=True)
    except Exception:
        return empty

    info = _parse_der_cert(der) if der else None
    if info is None:
        info = _tls_verified_fallback(host)
    if info is None:
        empty["version"] = proto or "N/A"
        return empty
    return {
        "version": proto or "N/A",
        "cn": info.get("cn") or "N/A",
        "sans": info.get("sans") or [],
        "issuer": info.get("issuer") or "N/A",
        "expires_in_days": info.get("expires_in_days"),
    }


def format_tls_summary(tls_info):
    proto = tls_info.get("version") or "N/A"
    cn = tls_info.get("cn") or "N/A"
    exp = tls_info.get("expires_in_days")
    exp_str = f"{exp}d" if exp is not None else "N/A"
    return f"TLS: {proto} | CN: {cn} | Expires in: {exp_str}"


# ====================== ASYNC DNS (aiodns 4.x SAFE) ======================
async def _dns_query_records(resolver, host, qtype):
    if not is_valid_hostname(host):
        return []
    if aiodns and resolver is not None:
        try:
            if hasattr(resolver, "query_dns"):
                res = await resolver.query_dns(host, qtype)
                if inspect.isawaitable(res):
                    res = await res
                records = getattr(res, "answer", None)
                return list(records) if records is not None else []
            res = await resolver.query(host, qtype)
            if inspect.isawaitable(res):
                res = await res
            return list(res) if isinstance(res, (list, tuple)) else []
        except Exception:
            return []
    return None


async def resolve_a_async(resolver, host):
    if not is_valid_hostname(host):
        return []
    try:
        if aiodns and resolver is not None:
            records = await _dns_query_records(resolver, host, "A")
            out = []
            for rec in records or []:
                data = getattr(rec, "data", rec)
                addr = getattr(data, "addr", None) or getattr(data, "host", None) or getattr(rec, "host", None)
                if addr:
                    out.append(str(addr))
            return out

        def _blocking():
            return sync_dns_records(host, "A")

        return await asyncio.get_running_loop().run_in_executor(None, _blocking)
    except Exception:
        return []


async def resolve_cname_async(resolver, host):
    if not is_valid_hostname(host):
        return []
    try:
        if aiodns and resolver is not None:
            records = await _dns_query_records(resolver, host, "CNAME")
            out = []
            for rec in records or []:
                data = getattr(rec, "data", rec)
                target = getattr(data, "cname", None) or getattr(data, "target", None) or getattr(rec, "cname", None)
                if target:
                    out.append(str(target).rstrip("."))
            return out

        def _blocking():
            return [c.rstrip(".") for c in sync_dns_records(host, "CNAME")]

        return await asyncio.get_running_loop().run_in_executor(None, _blocking)
    except Exception:
        return []


async def detect_wildcard_ips_async(resolver, domain):
    wild = set()
    for probe in (f"nonexistent-991827.{domain}", f"rand-probe-445566.{domain}"):
        if is_valid_hostname(probe, domain):
            for ip in await resolve_a_async(resolver, probe):
                wild.add(ip)
    return wild


# ====================== SMART SUBDOMAIN ENGINE ======================
def discover_sub_wordlist_files(custom_wl=None):
    files = []
    if custom_wl:
        p = Path(custom_wl)
        if p.is_file():
            return [p]
        if p.is_dir():
            return sorted(p.rglob("*.txt"))
    for p in SUBDOMAIN_WORDLIST_PATHS:
        if p.exists() and p.is_file() and p not in files:
            files.append(p)
    for d in SUBDOMAIN_WORDLIST_DIRS:
        if d.exists() and d.is_dir():
            for fp in sorted(d.glob("*.txt")):
                if fp not in files:
                    files.append(fp)
    return files


def load_sub_prefixes(max_words=0, custom_wl=None):
    files = discover_sub_wordlist_files(custom_wl=custom_wl)
    prefixes, seen, used = [], set(), []
    for fp in files:
        try:
            lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            continue
        used.append(str(fp))
        for line in lines:
            raw = line.strip().lower()
            if not raw or raw.startswith("#") or raw.startswith(".") or "/" in raw or "\\" in raw or "~" in raw or " " in raw:
                continue
            token = raw.split(".", 1)[0].strip()
            if is_valid_dns_label(token) and token not in seen:
                seen.add(token)
                prefixes.append(token)
                if max_words > 0 and len(prefixes) >= max_words:
                    return prefixes, ", ".join(used)
    if prefixes:
        return prefixes, ", ".join(used)
    fallback = ["www", "mail", "api", "admin", "dev", "stage", "staging", "test", "blog", "cdn", "app"]
    return (fallback[:max_words] if max_words > 0 else fallback), None


def collect_passive_sources(domain):
    cache_k = f"passive_v71:{domain}"
    cached = cache_get(cache_k)
    if isinstance(cached, dict):
        return {k: {h for h in v if is_valid_hostname(h, domain)} for k, v in cached.items()}

    def _clean(n):
        return str(n).strip().lstrip("*.").rstrip(".").lower()

    def src_crtsh():
        out = set()
        for e in get_json(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=8) or []:
            for n in str(e.get("name_value", "")).splitlines():
                c = _clean(n)
                if is_valid_hostname(c, domain):
                    out.add(c)
        return out

    def src_certspotter():
        out = set()
        cs = get_json(
            "https://api.certspotter.com/v1/issuances",
            params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
            timeout=6,
        )
        for item in cs or []:
            for n in item.get("dns_names", []):
                c = _clean(n)
                if is_valid_hostname(c, domain):
                    out.add(c)
        return out

    def src_otx():
        out = set()
        otx = get_json(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", timeout=6)
        for rec in (otx or {}).get("passive_dns", []):
            c = _clean(rec.get("hostname", ""))
            if is_valid_hostname(c, domain):
                out.add(c)
        return out

    def src_hackertarget():
        out = set()
        ht = get_text(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=6)
        if ht and "error" not in ht.lower():
            for line in ht.splitlines():
                c = _clean(line.split(",")[0])
                if is_valid_hostname(c, domain):
                    out.add(c)
        return out

    def src_urlscan():
        out = set()
        us = get_json(f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100", timeout=6)
        for res in (us or {}).get("results", []):
            c = _clean((res.get("page") or {}).get("domain", ""))
            if is_valid_hostname(c, domain):
                out.add(c)
        return out

    def src_anubis():
        out = set()
        data = get_json(f"https://jldc.me/anubis/subdomains/{domain}", timeout=8)
        if isinstance(data, list):
            for n in data:
                c = _clean(n)
                if is_valid_hostname(c, domain):
                    out.add(c)
        return out

    def src_rapiddns():
        out = set()
        # RapidDNS free page (HTML scrape — best-effort)
        try:
            txt = get_text(f"https://rapiddns.io/subdomain/{domain}?full=1", timeout=8) or ""
            for m in re.findall(r">([a-z0-9][a-z0-9.\-]*\." + re.escape(domain) + r")<", txt, re.I):
                c = _clean(m)
                if is_valid_hostname(c, domain):
                    out.add(c)
        except Exception:
            pass
        return out

    tasks = {
        "crt.sh": src_crtsh,
        "CertSpotter": src_certspotter,
        "AlienVault OTX": src_otx,
        "HackerTarget": src_hackertarget,
        "URLScan": src_urlscan,
        "Anubis": src_anubis,
        "RapidDNS": src_rapiddns,
    }
    buckets = {name: set() for name in tasks}
    with ThreadPoolExecutor(max_workers=len(tasks)) as ex:
        futs = {name: ex.submit(fn) for name, fn in tasks.items()}
        for name, fut in futs.items():
            try:
                buckets[name] = fut.result(timeout=12)
            except Exception:
                pass

    serializable = {k: sorted(v) for k, v in buckets.items()}
    if any(serializable.values()):
        cache_set(cache_k, serializable)
    return buckets


def generate_smart_permutations(discovered_hosts, domain, cap=120):
    labels = set()
    for h in discovered_hosts:
        if h.endswith("." + domain):
            sub = h[: -(len(domain) + 1)]
            for part in sub.split("."):
                if is_valid_dns_label(part) and len(part) <= 24:
                    labels.add(part.lower())

    env_suffixes = [
        "dev", "stage", "staging", "test", "beta", "old", "api", "admin", "internal",
        "prod", "uat", "qa", "sandbox", "demo", "cdn", "static", "assets", "mail", "vpn",
    ]
    perms = set()
    for lbl in sorted(labels)[:30]:
        for sfx in env_suffixes:
            if lbl != sfx:
                for cand in (f"{lbl}-{sfx}.{domain}", f"{sfx}-{lbl}.{domain}", f"{lbl}{sfx}.{domain}"):
                    if is_valid_hostname(cand, domain):
                        perms.add(cand)
        if lbl in ("dev", "api", "mail", "stage", "test", "admin", "cdn"):
            for alt in ("dev", "stage", "staging", "test", "old", "beta", "prod", "uat"):
                if alt != lbl:
                    c3 = f"{alt}.{domain}"
                    if is_valid_hostname(c3, domain):
                        perms.add(c3)
        if len(perms) >= cap:
            break
    return sorted(perms)[:cap]


# ====================== TECH & WORDPRESS DETECTION ======================
def extract_paths_from_robots_and_sitemap(domain, timeout=4):
    """Harvest Disallow/Allow paths from robots.txt and <loc> from sitemap.xml."""
    paths = []
    seen = set()
    try:
        robots = get_text(f"https://{domain}/robots.txt", timeout=timeout) or ""
        for line in robots.splitlines():
            m = re.match(r"(?i)^\s*(?:disallow|allow)\s*:\s*(/\S*)", line)
            if m:
                p = m.group(1).strip().split("?")[0].rstrip("/")
                if p and p != "/" and len(p) > 1 and p not in seen:
                    seen.add(p)
                    paths.append(p.lstrip("/"))
    except Exception:
        pass
    try:
        sm = get_text(f"https://{domain}/sitemap.xml", timeout=timeout) or ""
        for loc in re.findall(r"<loc>\s*(https?://[^<]+)\s*</loc>", sm, re.I):
            try:
                from urllib.parse import urlparse
                path = urlparse(loc).path
            except Exception:
                continue
            path = path.split("?")[0].rstrip("/")
            if path and path != "/" and path not in seen:
                seen.add(path)
                paths.append(path.lstrip("/"))
            if len(paths) >= 40:
                break
    except Exception:
        pass
    return paths[:40]


def extract_endpoints_from_html(html_text, domain=None, limit=40):
    """Best-effort extraction of interesting paths / API routes from HTML + inline JS."""
    if not html_text:
        return []
    found = []
    seen = set()
    # Absolute and relative paths that look like endpoints
    patterns = [
        r'["\']((?:https?://[^"\']+)?/[a-zA-Z0-9_\-./]{2,80})["\']',
        r'["\'](/api/[a-zA-Z0-9_\-./]{1,60})["\']',
        r'["\'](/[a-zA-Z0-9_\-]+/(?:v\d+/)?[a-zA-Z0-9_\-./]{1,50})["\']',
        r'(?:href|src|action)=["\'](/[^"\']{2,80})["\']',
    ]
    for pat in patterns:
        for m in re.finditer(pat, html_text):
            raw = m.group(1).strip()
            if raw.startswith("http"):
                # keep only same-domain paths
                if domain and domain not in raw.lower():
                    continue
                try:
                    from urllib.parse import urlparse
                    path = urlparse(raw).path
                except Exception:
                    continue
            else:
                path = raw
            path = path.split("?")[0].split("#")[0].strip()
            if not path.startswith("/") or path == "/" or len(path) < 3:
                continue
            # skip static assets
            if re.search(r"\.(css|js|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|map)(/|$)", path, re.I):
                continue
            key = path.lower().rstrip("/")
            if key in seen:
                continue
            seen.add(key)
            found.append(path.lstrip("/"))
            if len(found) >= limit:
                return found
    return found


def detect_tech_from_response(headers, html_text, extra_blobs=None):
    hdr_lines = [f"{k}: {v}" for k, v in (headers or {}).items()]
    cookies = [v for k, v in (headers or {}).items() if k.lower() == "set-cookie"]
    combined = "\n".join(hdr_lines + cookies + [html_text or ""] + list(extra_blobs or []))
    found, seen = [], set()
    for name, category, pattern, cve_key in TECH_SIGNATURES:
        m = re.search(pattern, combined, re.I)
        if m:
            ver = next((g for g in m.groups() if g), None)
            if name == "WordPress":
                ver = None
            key = (name, category, ver)
            if key not in seen:
                seen.add(key)
                found.append({"name": name, "category": category, "version": ver, "cve_key": cve_key})
    return found


def detect_wordpress_components(html_text):
    core_ver = None
    m = WP_CORE_VER_RE.search(html_text or "")
    if m:
        core_ver = m.group(1)

    plugins = {}
    for slug, ver in WP_PLUGIN_RE.findall(html_text or ""):
        s = slug.lower()
        plugins.setdefault(s, None if (core_ver and ver == core_ver) else ver)
    for slug in WP_PLUGIN_NAME_RE.findall(html_text or ""):
        plugins.setdefault(slug.lower(), None)

    themes = {}
    for slug, ver in WP_THEME_RE.findall(html_text or ""):
        themes.setdefault(slug.lower(), ver)
    for slug in WP_THEME_NAME_RE.findall(html_text or ""):
        themes.setdefault(slug.lower(), None)

    return core_ver, plugins, themes


def run_wpscan_if_requested(domain, do_wpscan):
    if not do_wpscan or not shutil.which("wpscan"):
        return None
    try:
        proc = subprocess.run(
            ["wpscan", "--url", f"https://{domain}", "--no-banner", "--format", "json", "--enumerate", "vp,vt"],
            capture_output=True, text=True, timeout=35,
        )
        return proc.stdout[:3000] if proc.stdout else None
    except Exception:
        return None


# ====================== ASYNC SUBDOMAIN & LIVE HOST PROBER ======================
async def resolve_and_classify_subdomains(
    candidates_with_origin, cf_nets, domain="", dns_concurrency=150, http_concurrency=100,
    dns_timeout=2.0, http_timeout=3.0, show_progress=True
):
    clean_candidates = {
        h.strip().lower().rstrip("."): orig
        for h, orig in (candidates_with_origin or {}).items()
        if is_valid_hostname(h, domain or None)
    }
    resolver = aiodns.DNSResolver(nameservers=["1.1.1.1", "8.8.8.8"], timeout=dns_timeout) if aiodns else None
    base_dom = domain or (next(iter(clean_candidates)).split(".", 1)[-1] if clean_candidates else "")
    wildcard = await detect_wildcard_ips_async(resolver, base_dom) if base_dom else set()
    dns_sem = asyncio.Semaphore(dns_concurrency)
    resolved = {}

    async def dns_worker(host, origin_tag, progress=None, task_id=None):
        try:
            async with dns_sem:
                ips = await resolve_a_async(resolver, host)
                cnames = await resolve_cname_async(resolver, host)
                for cn in cnames:
                    ips.extend(await resolve_a_async(resolver, cn))
                ips = [ip for ip in dict.fromkeys(ips) if ip not in wildcard]
                if ips:
                    resolved[host] = {
                        "host": host,
                        "origin": origin_tag,
                        "ips": ips,
                        "cnames": cnames,
                        "cf": any(is_cf_ip(ip, cf_nets) for ip in ips),
                    }
        except Exception:
            pass
        finally:
            if progress is not None:
                progress.update(task_id, advance=1)

    hosts_list = sorted(clean_candidates.keys())
    try:
        if Progress and show_progress and hosts_list:
            with Progress(
                TextColumn("[cyan]DNS resolving"), BarColumn(),
                MofNCompleteColumn(), TimeElapsedColumn(), console=RICH_CONSOLE,
            ) as progress:
                tid = progress.add_task("dns", total=len(hosts_list))
                await asyncio.gather(
                    *(dns_worker(h, clean_candidates[h], progress, tid) for h in hosts_list),
                    return_exceptions=True,
                )
        else:
            await asyncio.gather(
                *(dns_worker(h, clean_candidates[h]) for h in hosts_list),
                return_exceptions=True,
            )
    finally:
        if resolver is not None and hasattr(resolver, "close"):
            try:
                c = resolver.close()
                if inspect.isawaitable(c):
                    await c
            except Exception:
                pass

    connector = aiohttp.TCPConnector(limit=http_concurrency, limit_per_host=10, ssl=False)
    timeout = aiohttp.ClientTimeout(total=http_timeout)

    async with aiohttp.ClientSession(connector=connector, timeout=timeout, headers=UA) as session:
        async def probe_http(host, info):
            status_code = None
            title = None
            redirect_loc = None
            techs = []
            category = "DNS only"

            for scheme in ("https", "http"):
                url = f"{scheme}://{host}/"
                try:
                    async with session.get(url, allow_redirects=False, ssl=False) as resp:
                        status_code = resp.status
                        body = await resp.content.read(256 * 1024)
                        txt = body.decode("utf-8", errors="ignore")[:80000]
                        tm = TITLE_RE.search(txt)
                        if tm:
                            title = re.sub(r"\s+", " ", tm.group(1)).strip()[:60]
                        loc = resp.headers.get("Location")
                        if loc:
                            redirect_loc = loc[:100]
                        techs = detect_tech_from_response(resp.headers, txt)
                        if info["cf"]:
                            category = "Cloudflare protected"
                        elif status_code in (301, 302, 307, 308):
                            category = "Redirect"
                        else:
                            category = "Live HTTP/HTTPS"
                        break
                except Exception:
                    continue

            if info["cf"] and category == "DNS only":
                category = "Cloudflare protected"
            elif status_code is None and info["cnames"]:
                category = "CNAME"

            info.update({
                "status": status_code,
                "title": title,
                "redirect": redirect_loc,
                "techs": techs,
                "category": category,
            })

        await asyncio.gather(*(probe_http(h, info) for h, info in resolved.items()), return_exceptions=True)

    return resolved, sorted(wildcard)


# ====================== SMART DIRECTORY ENGINE + FINGERPRINTING ======================
def build_target_paths(host_techs, mode="fast", full_wordlist=False, max_paths=0):
    paths = []
    if full_wordlist:
        for p in FULL_PATH_WORDLIST_CANDIDATES:
            if p.exists() and p.is_file():
                for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                    w = line.strip().lstrip("/")
                    if w and not w.startswith("#") and " " not in w:
                        paths.append(w)
                break
    else:
        paths = list(FAST_CORE_PATHS) if mode == "fast" else list(dict.fromkeys(
            p for grp in CATEGORIZED_PATHS.values() for p in grp
        ))

    # Always append tech-specific paths (even with full wordlist)
    for t in host_techs or []:
        for extra in TECH_EXTRA_PATHS.get(t.get("name", ""), []):
            if extra not in paths:
                paths.append(extra)

    paths = list(dict.fromkeys(paths))
    if max_paths > 0:
        paths = paths[:max_paths]
    elif mode == "fast" and not full_wordlist:
        paths = paths[:120]
    return paths


def _fingerprint_body(body_bytes):
    digest = hashlib.md5(body_bytes).hexdigest()[:12]
    txt = body_bytes.decode("utf-8", errors="ignore")[:30000]
    tm = TITLE_RE.search(txt)
    title = re.sub(r"\s+", " ", tm.group(1)).strip()[:50] if tm else ""
    return digest, title


def verify_content(path, status, body):
    """True = content confirmed, False = soft-404 / fake hit, None = cannot verify."""
    if status != 200:
        return None
    p = path.lower().rstrip("/")
    head = body[:4096].decode("utf-8", errors="ignore")
    if p.endswith(".git/head"):
        return head.lstrip().startswith("ref:")
    if p.endswith(".env") or p.endswith(".env.example"):
        return bool(re.search(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", head, re.M))
    if p.endswith(("swagger.json", "openapi.json")):
        return '"swagger"' in head or '"openapi"' in head
    if p.endswith("robots.txt"):
        return bool(re.search(r"user-agent|disallow|sitemap", head, re.I))
    if p.endswith(("sitemap.xml", "sitemap_index.xml")):
        return "<urlset" in head or "<sitemapindex" in head
    if p.endswith(("wp-config.php", "wp-config.php.bak")):
        return "DB_NAME" in head or "DB_PASSWORD" in head
    if p.endswith(".sql"):
        return bool(re.search(r"CREATE TABLE|INSERT INTO|DROP TABLE", head, re.I))
    if p.endswith(".zip"):
        return body[:2] == b"PK"
    if p.endswith("composer.json"):
        return '"require"' in head or '"name"' in head
    return None


def dedupe_host_findings(findings):
    """Per-host noise filter keyed on (status, size, hash) — not on size alone."""
    sig = Counter((f["status"], f["size"], f["hash"]) for f in findings)
    clean, removed = [], 0
    for f in findings:
        if f.get("verified") is True:
            clean.append(f)
            continue
        if f["status"] in (403, 200) and sig[(f["status"], f["size"], f["hash"])] >= 3:
            removed += 1
            continue
        clean.append(f)
    return clean, removed


async def scan_host_directories_async(session, host, paths, http_sem, preferred_scheme=None):
    """Directory scan with HTTP/HTTPS awareness.
    Tries preferred_scheme first (if given), otherwise probes https then http.
    """
    schemes = []
    if preferred_scheme in ("https", "http"):
        schemes.append(preferred_scheme)
    for s in ("https", "http"):
        if s not in schemes:
            schemes.append(s)

    base_url = None
    for scheme in schemes:
        candidate = f"{scheme}://{host}/"
        try:
            async with http_sem:
                async with session.get(candidate, allow_redirects=False, ssl=False) as r:
                    # any response (even 4xx/5xx) means the scheme is reachable
                    _ = r.status
                    base_url = candidate
                    break
        except Exception:
            continue
    if base_url is None:
        return [], 0

    baselines = []
    for probe in (f"__p71_{random.randint(10**6, 10**7)}__", f"__p71_{random.randint(10**6, 10**7)}__.html"):
        try:
            async with http_sem:
                async with session.get(urljoin(base_url, probe), allow_redirects=False, ssl=False) as r:
                    b = await r.read()
                    hsh, ttl = _fingerprint_body(b)
                    baselines.append((r.status, len(b), hsh, ttl, r.headers.get("Location", "")))
        except Exception:
            pass

    def is_noise(st, sz, hsh, ttl, loc, path):
        # High-value paths are never treated as pure noise by hash alone
        high_value = any(k in path.lower() for k in (".env", ".git", "backup", "wp-config", "swagger", "robots.txt", "sitemap"))
        for bst, bsz, bhsh, bttl, bloc in baselines:
            if st == bst:
                if loc and bloc and loc == bloc:
                    return True
                if hsh == bhsh and not high_value:
                    return True
                if abs(sz - bsz) <= 30 and ttl == bttl and not high_value:
                    return True
        return False

    findings = []
    filtered_noise = 0

    async def check_path(p):
        nonlocal filtered_noise
        target = urljoin(base_url, p.lstrip("/"))
        try:
            async with http_sem:
                async with session.get(target, allow_redirects=False, ssl=False) as resp:
                    if resp.status not in (200, 201, 204, 301, 302, 307, 308, 401, 403):
                        return
                    # Cap body size to avoid loading huge responses into memory
                    body = await resp.content.read(512 * 1024)
                    sz = len(body)
                    # Prefer Content-Length when available for size reporting
                    try:
                        cl = resp.headers.get("Content-Length")
                        if cl and cl.isdigit():
                            sz = int(cl)
                    except Exception:
                        pass
                    verified = verify_content(p, resp.status, body)
                    if verified is False:
                        filtered_noise += 1
                        return
                    hsh, ttl = _fingerprint_body(body)
                    loc = resp.headers.get("Location", "")
                    if is_noise(resp.status, sz, hsh, ttl, loc, p):
                        filtered_noise += 1
                        return
                    risk = "HIGH" if any(k in p.lower() for k in (".env", ".git", "backup", "config", "wp-config", "swagger", "actuator")) else (
                        "MEDIUM" if resp.status in (200, 401, 403) else "LOW"
                    )
                    if verified is True:
                        confidence = "HIGH"
                    elif resp.status in (200, 301, 302, 401):
                        confidence = "MEDIUM"
                    else:
                        confidence = "LOW"
                    findings.append({
                        "host": host,
                        "url": target,
                        "path": p,
                        "status": resp.status,
                        "size": sz,
                        "title": ttl,
                        "hash": hsh,
                        "redirect": loc,
                        "risk": risk,
                        "confidence": confidence,
                        "verified": verified,
                        "evidence": f"HTTP {resp.status}, {sz}B, title='{ttl or '-'}', hash={hsh}",
                    })
        except Exception:
            pass

    await asyncio.gather(*(check_path(p) for p in paths), return_exceptions=True)

    clean, removed = dedupe_host_findings(findings)
    return clean, filtered_noise + removed


def filter_cross_host_403_noise(findings):
    """Drop 403 responses whose (size, hash) repeats on >=3 different hosts (generic WAF/edge page)."""
    hosts_by_sig = {}
    for f in findings:
        if f.get("status") == 403:
            hosts_by_sig.setdefault((f.get("size"), f.get("hash")), set()).add(f.get("host"))
    kept, removed = [], 0
    for f in findings:
        if f.get("status") == 403 and len(hosts_by_sig[(f.get("size"), f.get("hash"))]) >= 3:
            removed += 1
            continue
        kept.append(f)
    return kept, removed


# ====================== ORIGIN HUNTER & CVE / KEV ======================
def ripe_asn(ip):
    ck = f"asn71:{ip}"
    cached = cache_get(ck)
    if cached:
        return cached
    d = get_json("https://stat.ripe.net/data/prefix-overview/data.json", params={"resource": ip}, timeout=4)
    try:
        a = d["data"]["asns"][0]
        val = f"AS{a['asn']} {a['holder']}"
        cache_set(ck, val)
        return val
    except Exception:
        return "?"


def internetdb(ip):
    return get_json(f"https://internetdb.shodan.io/{ip}", timeout=4) or {}


def is_valid_cve(cid):
    m = re.match(r"^CVE-(\d{4})-(\d+)$", str(cid or "").strip(), re.I)
    if not m:
        return False
    yr, num = int(m.group(1)), int(m.group(2))
    return 1999 <= yr <= datetime.now().year + 1 and 1 <= num <= 9999999


def load_kev_set():
    cached = cache_get("kev71", ttl=KEV_CACHE_TTL)
    if isinstance(cached, list):
        return {c for c in cached if is_valid_cve(c)}
    data = get_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=10)
    kev = set()
    for item in (data or {}).get("vulnerabilities") or []:
        c = str(item.get("cveID") or "").upper().strip()
        if is_valid_cve(c):
            kev.add(c)
    if kev:
        cache_set("kev71", sorted(kev))
    return kev


def _cve_sort_key(c, kev):
    p = re.findall(r"\d+", c)
    return (c in kev, int(p[0]), int(p[1]))


def _query_nvd(vendor, product, ver):
    ck = f"nvd72:{vendor}:{product}:{ver}"
    cached = cache_get(ck, ttl=86400 * 3)
    if isinstance(cached, list):
        return cached
    headers = dict(UA)
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    try:
        r = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"cpeName": f"cpe:2.3:a:{vendor}:{product}:{ver}:*:*:*:*:*:*:*", "resultsPerPage": 200},
            headers=headers, timeout=12,
        )
        if r.status_code != 200:
            return []
        out = []
        for v in r.json().get("vulnerabilities", []):
            c = v.get("cve", {})
            cid = str(c.get("id", "")).upper()
            if c.get("vulnStatus") == "Rejected" or not is_valid_cve(cid):
                continue
            out.append(cid)
        cache_set(ck, out)
        return out
    except Exception as e:
        vprint(Fore.LIGHTBLACK_EX + f"    [!] NVD error ({product} {ver}): {e}")
        return []


def _query_osv(eco, name, ver):
    data = post_json(
        "https://api.osv.dev/v1/query",
        {"package": {"name": name, "ecosystem": eco}, "version": ver},
        timeout=6,
    )
    out = []
    for v in (data or {}).get("vulns") or []:
        for a in [v.get("id", "")] + (v.get("aliases") or []):
            u = str(a).upper()
            if is_valid_cve(u) and u not in out:
                out.append(u)
    return out


def _looks_like_real_version(ver):
    """Reject single-digit / asset cache versions that are not real package versions."""
    if not ver:
        return False
    s = str(ver).strip()
    if not VERSION_RE.match(s):
        return False
    parts = s.split(".")
    # reject pure cache-busting values like "1", "8", "2024"
    if len(parts) == 1 and (len(parts[0]) <= 2 or parts[0].startswith("20")):
        return False
    return True


def query_osv_for_tech(key, ver=None, limit=5):
    """Query CVE sources for a component+version.
    Returns (cve_list, query_was_version_specific).
    A non-empty list means the source *reported* CVEs for that version query —
    it does NOT prove the instance is exploitable. Always treat as needs-manual-verify.
    """
    k = (key or "").lower()
    if not _looks_like_real_version(ver):
        return [], False
    if k in OSV_ECOSYSTEMS:
        eco, name = OSV_ECOSYSTEMS[k]
        cves = _query_osv(eco, name, ver)
        version_queried = True
    elif k in NVD_CPE:
        vendor, product = NVD_CPE[k]
        cves = _query_nvd(vendor, product, ver)
        version_queried = True
    else:
        return [], False
    kev = load_kev_set()
    cves = sorted(set(cves), key=lambda c: _cve_sort_key(c, kev), reverse=True)
    return cves[:limit], version_queried and bool(cves)


def build_cves_and_findings(techs, wp_core, wp_plugins, kev_set):
    """Build CVE rows with honest status tags.
    STATUS tags:
      VERSION_QUERY  – sent specific version to OSV/NVD and received hits (still needs manual verify)
      ASSET_VER      – version came from asset ?ver= (low reliability)
      NO_VERSION     – skipped (should not appear)
    Confidence is capped: never claim confirmed vulnerability without affected-range proof.
    """
    cve_rows = []

    def _row(component, cves, version_queried, evidence, source_kind="signature"):
        has_kev = any(c in kev_set for c in cves)
        # Honest tags — never "VER" / "CONFIRMED"
        if source_kind == "asset_ver":
            tag = "ASSET_VER_QUERY"
            confidence = "LOW"
            risk = "MEDIUM" if has_kev else "LOW"
        elif version_queried:
            tag = "VERSION_QUERY"
            confidence = "MEDIUM" if has_kev else "LOW"
            risk = "HIGH" if has_kev else "MEDIUM"
        else:
            tag = "UNVERIFIED"
            confidence = "LOW"
            risk = "LOW"
        return {
            "component": component,
            "status_tag": tag,
            "cves": [f"{c}*KEV*" if c in kev_set else c for c in cves],
            "risk": risk,
            "confidence": confidence,
            "evidence": evidence + " | Manual verification required (affected-range not fully validated)",
        }

    for t in techs:
        k = t.get("cve_key")
        if not k:
            continue
        ver = t.get("version")
        cves, version_queried = query_osv_for_tech(k, ver, limit=5)
        if cves:
            cve_rows.append(_row(
                f"{t['name']} {ver or ''}".strip(),
                cves,
                version_queried,
                f"Detected {t['name']} version={ver or 'unknown'} via response signature",
                source_kind="signature",
            ))

    if wp_core:
        cves, version_queried = query_osv_for_tech("wordpress", wp_core, limit=5)
        if cves:
            cve_rows.append(_row(
                f"WordPress {wp_core}",
                cves,
                version_queried,
                f"WordPress meta generator version {wp_core}",
                source_kind="signature",
            ))

    # Only query plugins that have a real-looking version; skip pure asset cache values
    for slug, pver in list((wp_plugins or {}).items())[:6]:
        if not _looks_like_real_version(pver):
            continue
        cves, version_queried = query_osv_for_tech(slug, pver, limit=3)
        if cves:
            cve_rows.append(_row(
                f"WP Plugin {slug} {pver}".strip(),
                cves,
                version_queried,
                f"Plugin asset reference wp-content/plugins/{slug}?ver={pver}",
                source_kind="asset_ver",
            ))

    return cve_rows


# ====================== HTML & MARKDOWN REPORT GENERATORS ======================
def write_html_report(html_path, report):
    rows_html = []
    for f in report.get("findings", []):
        rows_html.append(
            f"<tr><td>{html.escape(f['host'])}</td>"
            f"<td><a href='{html.escape(f['url'])}'>{html.escape(f['url'])}</a></td>"
            f"<td>{f['status']}</td>"
            f"<td>{html.escape(f['risk'])}</td>"
            f"<td>{html.escape(f['confidence'])}</td>"
            f"<td>{html.escape(f['evidence'])}</td></tr>"
        )

    sub_rows = []
    for s in report.get("subdomains", []):
        t_str = ", ".join(x["name"] for x in s.get("techs", [])) or "-"
        sub_rows.append(
            f"<tr><td>{html.escape(s['host'])}</td>"
            f"<td>{html.escape(s['category'])}</td>"
            f"<td>{html.escape(', '.join(s.get('ips', [])) or '-')}</td>"
            f"<td>{html.escape(t_str)}</td>"
            f"<td>{html.escape(s['origin'])}</td></tr>"
        )

    cve_rows_html = []
    for c in report.get("cve_intelligence", []):
        cve_rows_html.append(
            f"<tr><td>{html.escape(c['component'])}</td>"
            f"<td>{html.escape(c['status_tag'])}</td>"
            f"<td>{html.escape(c['risk'])}</td>"
            f"<td>{html.escape(c['confidence'])}</td>"
            f"<td>{html.escape(', '.join(c['cves']))}</td>"
            f"<td>{html.escape(c['evidence'])}</td></tr>"
        )

    tls = report.get("tls", {})
    dns_info = report.get("dns_email", {})
    exp_val = tls.get("expires_in_days")
    exp_disp = f"{exp_val}d" if exp_val is not None else "N/A"
    origin_strong = len((report.get("origin_candidates") or {}).get("strong") or [])
    origin_weak = len((report.get("origin_candidates") or {}).get("weak_filtered") or [])
    high_conf_findings = sum(1 for f in report.get("findings", []) if f.get("confidence") == "HIGH")
    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Paplikon 7.1 EASM Report — {html.escape(report['domain'])}</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }}
h1, h2 {{ color: #38bdf8; }}
table {{ width: 100%; border-collapse: collapse; margin: 12px 0 28px 0; background: #1e293b; }}
th, td {{ border: 1px solid #334155; padding: 8px 10px; text-align: left; font-size: 13px; }}
th {{ background: #0f172a; color: #93c5fd; }}
a {{ color: #7dd3fc; }}
.box {{ background: #1e293b; padding: 14px; border-radius: 6px; margin-bottom: 20px; border: 1px solid #334155; }}
.note {{ color: #94a3b8; font-size: 12px; margin-top: 8px; }}
</style>
</head>
<body>
<h1>Paplikon 7.1 EASM Report: {html.escape(report['domain'])}</h1>
<div class="box">
  <strong>Mode:</strong> {html.escape(report['mode'])} | <strong>Elapsed:</strong> {report['elapsed_seconds']}s<br>
  <strong>TLS:</strong> {html.escape(str(tls.get('version') or 'N/A'))} | <strong>CN:</strong> {html.escape(str(tls.get('cn') or 'N/A'))} | <strong>Issuer:</strong> {html.escape(str(tls.get('issuer') or 'N/A'))} | <strong>Expires in:</strong> {html.escape(exp_disp)}<br>
  <strong>SPF:</strong> {html.escape(str(dns_info.get('spf')))} | <strong>DMARC:</strong> {html.escape(str(dns_info.get('dmarc')))} | <strong>CAA:</strong> {html.escape(', '.join(dns_info.get('caa') or []) or 'None')}<br>
  <strong>Summary:</strong> Subdomains={len(sub_rows)} | Findings={len(rows_html)} (HIGH conf={high_conf_findings}) | Possible origin IPs={origin_strong} | CDN/edge={origin_weak} | CVE components={len(cve_rows_html)}
  <div class="note">All findings require manual verification. Origin candidates are never treated as confirmed without extra evidence.</div>
</div>
<h2>Subdomains ({len(sub_rows)})</h2>
<table><tr><th>Host</th><th>Category</th><th>IPs</th><th>Tech</th><th>Source</th></tr>{''.join(sub_rows)}</table>
<h2>Directory & Endpoint Findings ({len(rows_html)})</h2>
<table><tr><th>Host</th><th>URL</th><th>Status</th><th>Risk</th><th>Confidence</th><th>Evidence</th></tr>{''.join(rows_html)}</table>
<h2>CVE & KEV Intelligence ({len(cve_rows_html)})</h2>
<table><tr><th>Component</th><th>Verification</th><th>Risk</th><th>Confidence</th><th>CVEs</th><th>Evidence</th></tr>{''.join(cve_rows_html)}</table>
</body></html>"""
    Path(html_path).write_text(doc, encoding="utf-8")


def _md_cell(val):
    """Escape pipe and newlines so Markdown tables stay intact."""
    s = str(val if val is not None else "")
    return s.replace("|", "\\|").replace("\n", " ").replace("\r", "")


def write_markdown_report(md_path, report):
    tls = report.get("tls", {})
    exp_val = tls.get("expires_in_days")
    exp_disp = f"{exp_val}d" if exp_val is not None else "N/A"
    lines = [
        f"# Paplikon 7.1 EASM Report: {_md_cell(report['domain'])}",
        f"- **Mode:** {_md_cell(report['mode'])} | **Elapsed:** {report['elapsed_seconds']}s",
        f"- **TLS:** {_md_cell(tls.get('version') or 'N/A')} | **CN:** {_md_cell(tls.get('cn') or 'N/A')} | **Expires in:** {exp_disp}",
        "",
        "## Subdomains",
        "| Host | Category | IPs | Tech |",
        "|---|---|---|---|",
    ]
    for s in report.get("subdomains", []):
        t_str = ", ".join(x["name"] for x in s.get("techs", [])) or "-"
        lines.append(
            f"| {_md_cell(s['host'])} | {_md_cell(s['category'])} | "
            f"{_md_cell(', '.join(s.get('ips', [])) or '-')} | {_md_cell(t_str)} |"
        )

    lines.extend([
        "",
        "## Directory & Endpoint Findings",
        "| URL | Status | Risk | Confidence | Evidence |",
        "|---|---|---|---|---|",
    ])
    for f in report.get("findings", []):
        lines.append(
            f"| {_md_cell(f['url'])} | {f['status']} | {_md_cell(f['risk'])} | "
            f"{_md_cell(f['confidence'])} | {_md_cell(f['evidence'])} |"
        )

    lines.extend([
        "",
        "## CVE & KEV Intelligence",
        "| Component | Verification | Risk | CVEs |",
        "|---|---|---|---|",
    ])
    for c in report.get("cve_intelligence", []):
        lines.append(
            f"| {_md_cell(c['component'])} | {_md_cell(c['status_tag'])} | "
            f"{_md_cell(c['risk'])} | {_md_cell(', '.join(c['cves']))} |"
        )

    Path(md_path).write_text("\n".join(lines) + "\n", encoding="utf-8")


# ====================== MAIN ORCHESTRATOR ======================
async def run_easm_async(args):
    start_ts = time.monotonic()
    budget_sec = 40.0 if args.mode == "fast" else 180.0
    domain = args.domain.strip().lower().replace("https://", "").replace("http://", "").split("/", 1)[0].rstrip(".")

    cf_nets = load_cf_ranges()
    dns_email = audit_dns_email(domain)
    tls_info = audit_tls(domain)

    print(Fore.BLUE + "=== TLS & DNS/EMAIL POSTURE ===")
    print(Fore.BLUE + f"  {format_tls_summary(tls_info)}")
    if tls_info.get("issuer") and tls_info.get("issuer") != "N/A":
        print(Fore.LIGHTBLACK_EX + f"  Issuer: {tls_info['issuer']}")
    if tls_info.get("sans"):
        print(Fore.LIGHTBLACK_EX + f"  SANs: {', '.join(tls_info['sans'][:6])}")
    for issue in dns_email.get("issues") or []:
        print(Fore.YELLOW + f"  [!] {issue}")
    print()

    cand_sources = {domain: "root"}
    passive_buckets = collect_passive_sources(domain)
    for src_name, hosts in passive_buckets.items():
        for h in hosts:
            if is_valid_hostname(h, domain):
                cand_sources.setdefault(h, f"passive:{src_name}")

    wl_cap = args.max_words if args.max_words > 0 else (2500 if args.mode == "fast" else 5000)
    if not args.no_sub_wordlist:
        prefixes, _ = load_sub_prefixes(max_words=wl_cap, custom_wl=args.wordlist)
        for p in prefixes:
            cand = f"{p}.{domain}"
            if is_valid_hostname(cand, domain):
                cand_sources.setdefault(cand, "wordlist" if not args.wordlist else "custom-wordlist")

    perms = generate_smart_permutations(list(cand_sources.keys()), domain, cap=80 if args.mode == "fast" else 200)
    for ph in perms:
        if is_valid_hostname(ph, domain):
            cand_sources.setdefault(ph, "permutation")

    # Enforce scope on every candidate host (not only the root domain)
    scope_set = load_scope(args.scope) if args.scope else None
    if scope_set is not None:
        before = len(cand_sources)
        cand_sources = {h: o for h, o in cand_sources.items() if domain_in_scope(h, scope_set)}
        dropped = before - len(cand_sources)
        if dropped:
            print(Fore.YELLOW + f"  [scope] Dropped {dropped} out-of-scope candidates")

    resolved_map, wildcard_ips = await resolve_and_classify_subdomains(
        cand_sources,
        cf_nets=cf_nets,
        domain=domain,
        dns_concurrency=args.dns_concurrency,
        http_concurrency=args.http_concurrency,
        dns_timeout=args.dns_timeout,
        http_timeout=args.http_timeout,
        show_progress=not args.no_progress,
    )

    asn_cache = {}
    for h, info in resolved_map.items():
        for ip in info.get("ips", []):
            if ip not in asn_cache:
                asn_cache[ip] = ripe_asn(ip)
            if is_excluded_origin_asn(asn_cache[ip]) and (
                "CLOUDFLARE" in asn_cache[ip].upper()
                or "AS13335" in asn_cache[ip].upper()
                or "AS209242" in asn_cache[ip].upper()
            ):
                info["cf"] = True
                if info["category"] in ("DNS only", "Live HTTP/HTTPS", "CNAME"):
                    info["category"] = "Cloudflare protected"

    root_info = resolved_map.get(domain, {"techs": [], "ips": []})
    root_techs = list(root_info.get("techs", []))

    wp_core, wp_plugins, wp_themes = None, {}, {}
    extracted_endpoints = []
    try:
        r0 = requests.get(f"https://{domain}", headers=UA, timeout=4, verify=False, allow_redirects=True)
        root_html = (r0.text or "")[:120000]
        extra_techs = detect_tech_from_response(r0.headers, root_html)
        seen_names = {x["name"] for x in root_techs}
        for et in extra_techs:
            if et["name"] not in seen_names:
                root_techs.append(et)
                seen_names.add(et["name"])
        wp_core, wp_plugins, wp_themes = detect_wordpress_components(root_html)
        extracted_endpoints = extract_endpoints_from_html(root_html, domain=domain, limit=35)
        # Merge robots.txt / sitemap.xml paths
        for p in extract_paths_from_robots_and_sitemap(domain):
            if p not in extracted_endpoints:
                extracted_endpoints.append(p)
    except Exception:
        pass

    if root_techs:
        print(Fore.MAGENTA + "=== DETECTED TECHNOLOGIES ===")
        for t in root_techs:
            print(Fore.MAGENTA + f"  [{t['category']}] {t['name']}{' ' + t['version'] if t.get('version') else ''}")
        print()

    if extracted_endpoints:
        print(Fore.MAGENTA + f"=== JS/HTML ENDPOINTS EXTRACTED ({len(extracted_endpoints)}) ===")
        for ep in extracted_endpoints[:12]:
            print(Fore.MAGENTA + f"  /{ep}")
        if len(extracted_endpoints) > 12:
            print(Fore.LIGHTBLACK_EX + f"  ... ({len(extracted_endpoints) - 12} more)")
        print()

    if wp_core or wp_plugins or wp_themes:
        print(Fore.MAGENTA + "=== WORDPRESS COMPONENTS (strict attribution) ===")
        if wp_core:
            print(Fore.MAGENTA + f"  Core: {wp_core}")
        for slug, ver in sorted(wp_plugins.items()):
            if ver and _looks_like_real_version(ver):
                vlabel = ver
            elif ver:
                vlabel = f"asset-ver={ver} (unreliable)"
            else:
                vlabel = "ver unknown"
            print(Fore.MAGENTA + f"  Plugin: {slug} ({vlabel})")
        for slug, ver in sorted(wp_themes.items()):
            if ver and _looks_like_real_version(ver):
                vlabel = ver
            elif ver:
                vlabel = f"asset-ver={ver} (unreliable)"
            else:
                vlabel = "ver unknown"
            print(Fore.MAGENTA + f"  Theme: {slug} ({vlabel})")
        print()

    wpscan_out = run_wpscan_if_requested(domain, args.wpscan)

    cat_counts = Counter(info["category"] for info in resolved_map.values())
    print(Fore.CYAN + f"=== SMART SUBDOMAIN ENGINE ({len(resolved_map)} resolved, wildcard: {len(wildcard_ips)}) ===")
    # Passive source statistics
    src_stats = {name: len(hosts) for name, hosts in (passive_buckets or {}).items() if hosts}
    if src_stats:
        print(Fore.CYAN + "  Sources: " + ", ".join(f"{k}={v}" for k, v in sorted(src_stats.items(), key=lambda x: -x[1])))
    print(Fore.CYAN + "  Categories: " + ", ".join(f"{k}={v}" for k, v in sorted(cat_counts.items())))
    for h, info in sorted(resolved_map.items())[:25]:
        t_list = ", ".join(x["name"] for x in info.get("techs", [])) or "-"
        print(Fore.GREEN + f"  {h:32} [{info['category']:20}] IPs={','.join(info['ips'][:2]) or '-'} | Tech={t_list}")
    if len(resolved_map) > 25:
        print(Fore.LIGHTBLACK_EX + f"  ... ({len(resolved_map) - 25} more hosts)")
    print()

    live_hosts = [
        h for h, info in resolved_map.items()
        if info.get("category") in ("Live HTTP/HTTPS", "Cloudflare protected", "Redirect")
    ]
    live_hosts.sort(key=lambda x: (0 if x == domain else 1, x))
    # Fast: prioritize root + a few live hosts. Deep: broader coverage.
    host_cap = 8 if args.mode == "fast" else 30
    scan_hosts = live_hosts[:host_cap] if not args.no_paths else []

    all_findings = []
    total_filtered_noise = 0
    if scan_hosts:
        http_sem = asyncio.Semaphore(args.http_concurrency)
        connector = aiohttp.TCPConnector(limit=args.http_concurrency, limit_per_host=12, ssl=False)
        timeout = aiohttp.ClientTimeout(total=args.http_timeout)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout, headers=UA) as session:
            for h in scan_hosts:
                if (time.monotonic() - start_ts) > (budget_sec - 5.0):
                    vprint(Fore.YELLOW + "    [!] Time budget reached; skipping remaining directory hosts.")
                    break
                h_techs = resolved_map.get(h, {}).get("techs") or root_techs
                p_list = build_target_paths(h_techs, mode=args.mode, full_wordlist=args.full_wordlist, max_paths=args.max_paths)
                # Merge JS/HTML-extracted endpoints for the root host
                if h == domain and extracted_endpoints:
                    for ep in extracted_endpoints:
                        if ep not in p_list:
                            p_list.append(ep)
                    if args.max_paths > 0:
                        p_list = p_list[: args.max_paths]
                # Prefer https when the host was classified as live; function still falls back to http
                f_list, noise_cnt = await scan_host_directories_async(
                    session, h, p_list, http_sem, preferred_scheme="https"
                )
                all_findings.extend(f_list)
                total_filtered_noise += noise_cnt

    all_findings, cross_403_noise = filter_cross_host_403_noise(all_findings)
    total_filtered_noise += cross_403_noise

    print(Fore.CYAN + f"=== SMART DIRECTORY ENGINE ({len(all_findings)} findings across {len(scan_hosts)} hosts, filtered {total_filtered_noise} noise) ===")
    for item in all_findings[:40]:
        print(Fore.CYAN + f"  [{item['status']}] {item['url']} ({item['size']}B) | risk={item['risk']} conf={item['confidence']}")
    if len(all_findings) > 40:
        print(Fore.LIGHTBLACK_EX + f"  ... ({len(all_findings) - 40} more findings)")
    print()

    strong_cands = []
    weak_cands = []
    seen_ips = set()
    for h, info in resolved_map.items():
        for ip in info.get("ips", []):
            if ip in seen_ips or not is_public_ipv4(ip):
                continue
            seen_ips.add(ip)
            asn = asn_cache.get(ip) or ripe_asn(ip)
            db = internetdb(ip)
            ports = db.get("ports", []) or []
            # Heuristic score — never claims "confirmed origin"
            score = 30 + min(len(ports) * 4, 25)
            if any(p in ports for p in (80, 443, 8080, 8443)):
                score += 8
            if is_cf_ip(ip, cf_nets) or is_excluded_origin_asn(asn):
                label = "cdn_edge"
                score = 5
                conf = "LOW"
            else:
                # Shared hosting / cloud ASNs get lower confidence
                low = (asn or "").upper()
                if any(x in low for x in ("DIGITALOCEAN", "LINODE", "HETZNER", "OVH", "AMAZON", "GOOGLE", "MICROSOFT", "AZURE")):
                    label = "possible_origin_cloud"
                    conf = "MEDIUM"
                    score = max(score - 10, 15)
                else:
                    label = "possible_origin"
                    conf = "MEDIUM" if len(ports) >= 2 else "LOW"
            row = {
                "ip": ip,
                "host": h,
                "asn": asn,
                "ports": ports,
                "vulns": [v for v in (db.get("vulns") or []) if is_valid_cve(v)],
                "score": score,
                "label": label,
                "confidence": conf,
            }
            if label == "cdn_edge":
                weak_cands.append(row)
            else:
                strong_cands.append(row)

    strong_cands.sort(key=lambda x: -x["score"])
    weak_cands.sort(key=lambda x: x["ip"])

    print(Fore.GREEN + f"--- POSSIBLE ORIGIN CANDIDATES (non-CDN/edge) ({len(strong_cands)}) ---")
    print(Fore.LIGHTBLACK_EX + "  Labels: possible_origin / possible_origin_cloud — never treated as confirmed")
    for oc in strong_cands[:15]:
        print(Fore.GREEN + f"  {oc['ip']:16} [{oc['label']:22}] conf={oc['confidence']:6} score={oc['score']:3} host={oc['host']} | {oc['asn']} | ports={oc['ports'][:8]}")
    if weak_cands:
        print(Fore.YELLOW + f"--- CDN / EDGE / FILTERED ({len(weak_cands)}) ---")
        for fc in weak_cands[:10]:
            print(Fore.YELLOW + f"  {fc['ip']:16} [cdn_edge] host={fc['host']} | {fc['asn']} | ports={fc['ports'][:8]}")
    print()

    kev_set = load_kev_set()
    cve_rows = build_cves_and_findings(root_techs, wp_core, wp_plugins, kev_set)
    print(Fore.YELLOW + f"=== CVE & KEV INTELLIGENCE ({len(cve_rows)} components) ===")
    for cr in cve_rows:
        print(Fore.YELLOW + f"  {cr['component']:28} [{cr['status_tag']:16}] risk={cr['risk']} -> {', '.join(cr['cves'])}")

    elapsed = round(time.monotonic() - start_ts, 2)
    print(Fore.LIGHTBLACK_EX + f"\nCompleted in {elapsed}s. All findings require manual verification.\n")

    report = {
        "domain": domain,
        "mode": args.mode,
        "elapsed_seconds": elapsed,
        "dns_email": dns_email,
        "tls": tls_info,
        "wildcard_ips": wildcard_ips,
        "subdomains": list(resolved_map.values()),
        "wordpress": {"core": wp_core, "plugins": wp_plugins, "themes": wp_themes, "wpscan": wpscan_out},
        "findings": all_findings,
        "origin_candidates": {"strong": strong_cands, "weak_filtered": weak_cands},
        "cve_intelligence": cve_rows,
    }

    if args.output:
        out_p = Path(args.output)
        out_p.write_text(json_dumps(report), encoding="utf-8")
        suffix_note = " (JSON content)" if out_p.suffix.lower() != ".json" else ""
        print(Fore.GREEN + f"[+] JSON saved: {args.output}{suffix_note}")
    if args.html:
        write_html_report(args.html, report)
        print(Fore.GREEN + f"[+] HTML report saved: {args.html}")
    if args.md:
        write_markdown_report(args.md, report)
        print(Fore.GREEN + f"[+] Markdown report saved: {args.md}")


def build_parser():
    parser = argparse.ArgumentParser(description="Paplikon OSINT Framework v7.1")
    parser.add_argument("-d", "--domain", required=True, help="Target domain")
    parser.add_argument("--mode", choices=["fast", "deep"], default="fast", help="Scan profile: fast (~30-40s) or deep")
    parser.add_argument("-o", "--output", help="Output JSON file path (writes JSON even if extension is .txt)")
    parser.add_argument("--html", help="Output HTML report path")
    parser.add_argument("--md", help="Output Markdown report path")
    parser.add_argument("-w", "--wordlist", help="Custom subdomain wordlist (merged with passive & smart sources)")
    parser.add_argument("--max-words", type=int, default=0, help="Max subdomain words")
    parser.add_argument("--no-sub-wordlist", action="store_true", help="Skip subdomain wordlist")
    parser.add_argument("--no-paths", action="store_true", help="Skip directory scan")
    parser.add_argument("--full-wordlist", action="store_true", help="Use full on-disk path wordlist")
    parser.add_argument("--max-paths", type=int, default=0, help="Max paths per host")
    parser.add_argument("--wpscan", action="store_true", help="Run wpscan if installed")
    parser.add_argument("--dns-concurrency", type=int, default=150)
    parser.add_argument("--http-concurrency", type=int, default=100)
    parser.add_argument("--dns-timeout", type=float, default=2.0)
    parser.add_argument("--http-timeout", type=float, default=3.0)
    parser.add_argument("--no-progress", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--no-banner", action="store_true")
    parser.add_argument("--scope", help="Scope allow-list file")
    return parser


def main():
    global VERBOSE
    parser = build_parser()

    if "-h" in sys.argv or "--help" in sys.argv:
        if "--no-banner" not in sys.argv:
            banner()
        parser.print_help()
        sys.exit(0)

    if len(sys.argv) == 1:
        banner()
        parser.print_help()
        sys.exit(1)

    args = parser.parse_args()
    VERBOSE = args.verbose
    if not args.no_banner:
        banner()
    require_async_engine()

    clean_dom = args.domain.strip().lower().replace("https://", "").replace("http://", "").split("/", 1)[0].rstrip(".")
    if args.scope and not domain_in_scope(clean_dom, load_scope(args.scope)):
        print(Fore.RED + f"[X] Target '{clean_dom}' is not in scope '{args.scope}'.")
        sys.exit(1)

    if uvloop is not None and sys.platform != "win32":
        try:
            uvloop.install()
        except Exception:
            pass

    try:
        asyncio.run(run_easm_async(args))
    except KeyboardInterrupt:
        print(Fore.YELLOW + "\n[!] Interrupted.")
        os._exit(0)


if __name__ == "__main__":
    main()
