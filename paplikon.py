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


def is_valid_dns_label(label):
    if not label:
        return False
    s = str(label).strip().lower()
    if len(s) > 63 or s.startswith("-") or s.endswith("-") or "--" in s:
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


def registrable_domain(domain):
    if tldextract:
        ext = tldextract.extract(domain)
        return ".".join(p for p in (ext.domain, ext.suffix) if p) or domain
    parts = domain.lower().rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def load_scope(scope_file):
    p = Path(scope_file)
    if not p.exists():
        print(Fore.RED + f"[X] Scope file not found: {scope_file}")
        sys.exit(1)
    entries = set()
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip().lower()
        if line and not line.startswith("#"):
            entries.add(line.lstrip("*.").rstrip("."))
    return entries


def domain_in_scope(domain, scope_set):
    d = domain.lower().rstrip(".")
    for e in scope_set:
        if d == e or d.endswith("." + e):
            return True
    if tldextract and registrable_domain(d) in {registrable_domain(e) for e in scope_set}:
        return True
    return False


def load_cf_ranges():
    v4, v6 = [], []
    try:
        txt4 = requests.get("https://www.cloudflare.com/ips-v4", timeout=4).text.split()
        v4 = [ipaddress.ip_network(n.strip()) for n in txt4 if n.strip()]
    except Exception:
        pass
    for n in CF_IPV4_LIST:
        net = ipaddress.ip_network(n)
        if net not in v4:
            v4.append(net)
    try:
        txt6 = requests.get("https://www.cloudflare.com/ips-v6", timeout=4).text.split()
        v6 = [ipaddress.ip_network(n.strip()) for n in txt6 if n.strip()]
    except Exception:
        pass
    for n in CF_IPV6_LIST:
        net = ipaddress.ip_network(n)
        if net not in v6:
            v6.append(net)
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


def audit_tls(host):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, 443), timeout=2.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                proto = ssock.version()
                cert = ssock.getpeercert(binary_form=False) or {}
                cn = None
                for rdn in cert.get("subject", ()):
                    for k, v in rdn:
                        if str(k).lower() in ("commonname", "cn", "2.5.4.3") and v:
                            cn = str(v)
                sans = [str(val) for typ, val in cert.get("subjectAltName", ()) if str(typ).upper() == "DNS" and val]
                if not cn and sans:
                    cn = sans[0]
                issuer = _extract_name_parts(cert.get("issuer")) or None
                exp_days = None
                not_after = cert.get("notAfter")
                if not_after:
                    cleaned = re.sub(r"\s+", " ", str(not_after)).strip()
                    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y", "%Y-%m-%d %H:%M:%S"):
                        try:
                            dt = datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
                            exp_days = (dt - datetime.now(timezone.utc)).days
                            break
                        except ValueError:
                            continue
                return {
                    "version": proto,
                    "cn": cn or "N/A",
                    "sans": sans[:12],
                    "issuer": issuer or "N/A",
                    "expires_in_days": exp_days,
                }
    except Exception:
        return {"version": "N/A", "cn": "N/A", "sans": [], "issuer": "N/A", "expires_in_days": None}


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
        return []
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

    buckets = {
        "crt.sh": set(),
        "CertSpotter": set(),
        "AlienVault OTX": set(),
        "HackerTarget": set(),
        "URLScan": set(),
    }

    data = get_json(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=8)
    for e in data or []:
        for n in str(e.get("name_value", "")).splitlines():
            clean = n.strip().lstrip("*.").rstrip(".").lower()
            if is_valid_hostname(clean, domain):
                buckets["crt.sh"].add(clean)

    cs = get_json(
        "https://api.certspotter.com/v1/issuances",
        params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
        timeout=6,
    )
    for item in cs or []:
        for n in item.get("dns_names", []):
            clean = n.strip().lstrip("*.").rstrip(".").lower()
            if is_valid_hostname(clean, domain):
                buckets["CertSpotter"].add(clean)

    otx = get_json(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", timeout=6)
    for rec in (otx or {}).get("passive_dns", []):
        hn = str(rec.get("hostname", "")).strip().rstrip(".").lower()
        if is_valid_hostname(hn, domain):
            buckets["AlienVault OTX"].add(hn)

    ht = get_text(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=6)
    if ht and "error" not in ht.lower():
        for line in ht.splitlines():
            parts = line.split(",")
            if parts:
                hn = parts[0].strip().rstrip(".").lower()
                if is_valid_hostname(hn, domain):
                    buckets["HackerTarget"].add(hn)

    us = get_json(f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100", timeout=6)
    for res in (us or {}).get("results", []):
        pg = (res.get("page") or {}).get("domain", "").strip().rstrip(".").lower()
        if is_valid_hostname(pg, domain):
            buckets["URLScan"].add(pg)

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

    env_suffixes = ["dev", "stage", "staging", "test", "beta", "old", "api", "admin", "internal"]
    perms = set()
    for lbl in sorted(labels)[:25]:
        for sfx in env_suffixes:
            if lbl != sfx:
                c1 = f"{lbl}-{sfx}.{domain}"
                c2 = f"{sfx}-{lbl}.{domain}"
                if is_valid_hostname(c1, domain):
                    perms.add(c1)
                if is_valid_hostname(c2, domain):
                    perms.add(c2)
        if lbl in ("dev", "api", "mail", "stage", "test"):
            for alt in ("dev", "stage", "staging", "test", "old", "beta"):
                if alt != lbl:
                    c3 = f"{alt}.{domain}"
                    if is_valid_hostname(c3, domain):
                        perms.add(c3)
        if len(perms) >= cap:
            break
    return sorted(perms)[:cap]


# ====================== TECH & WORDPRESS DETECTION ======================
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
                        body = await resp.read()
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
    if full_wordlist:
        for p in FULL_PATH_WORDLIST_CANDIDATES:
            if p.exists() and p.is_file():
                items = []
                for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                    w = line.strip().lstrip("/")
                    if w and not w.startswith("#") and " " not in w:
                        items.append(w)
                items = list(dict.fromkeys(items))
                return items[:max_paths] if max_paths > 0 else items

    paths = list(FAST_CORE_PATHS) if mode == "fast" else list(dict.fromkeys(
        p for grp in CATEGORIZED_PATHS.values() for p in grp
    ))
    for t in host_techs or []:
        for extra in TECH_EXTRA_PATHS.get(t.get("name", ""), []):
            if extra not in paths:
                paths.append(extra)

    if max_paths > 0:
        paths = paths[:max_paths]
    elif mode == "fast":
        paths = paths[:120]
    return paths


def _fingerprint_body(body_bytes):
    digest = hashlib.md5(body_bytes).hexdigest()[:12]
    txt = body_bytes.decode("utf-8", errors="ignore")[:30000]
    tm = TITLE_RE.search(txt)
    title = re.sub(r"\s+", " ", tm.group(1)).strip()[:50] if tm else ""
    return digest, title


async def scan_host_directories_async(session, host, paths, http_sem):
    base_url = f"https://{host}/"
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

    def is_noise(st, sz, hsh, ttl, loc):
        for bst, bsz, bhsh, bttl, bloc in baselines:
            if st == bst:
                if hsh == bhsh or (loc and bloc and loc == bloc):
                    return True
                if abs(sz - bsz) <= 30 and ttl == bttl:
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
                    body = await resp.read()
                    sz = len(body)
                    hsh, ttl = _fingerprint_body(body)
                    loc = resp.headers.get("Location", "")
                    if is_noise(resp.status, sz, hsh, ttl, loc):
                        filtered_noise += 1
                        return
                    risk = "HIGH" if any(k in p.lower() for k in (".env", ".git", "backup", "config", "wp-config", "swagger", "actuator")) else (
                        "MEDIUM" if resp.status in (200, 401, 403) else "LOW"
                    )
                    confidence = "HIGH" if resp.status == 200 else ("MEDIUM" if resp.status in (301, 302, 401) else "LOW")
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
                        "evidence": f"HTTP {resp.status}, {sz}B, title='{ttl or '-'}', hash={hsh}",
                    })
        except Exception:
            pass

    await asyncio.gather(*(check_path(p) for p in paths), return_exceptions=True)

    c403_sizes = Counter(f["size"] for f in findings if f["status"] == 403)
    c200_sizes = Counter(f["size"] for f in findings if f["status"] == 200)

    clean = []
    for f in findings:
        if f["status"] == 403 and c403_sizes[f["size"]] >= 2:
            filtered_noise += 1
            continue
        if f["status"] == 200 and c200_sizes[f["size"]] >= 3:
            filtered_noise += 1
            continue
        clean.append(f)

    return clean, filtered_noise


def filter_cross_host_403_noise(findings):
    """Filter identical-size 403 responses repeated across multiple hosts (e.g., backup.zip 41294B)."""
    c403_global = Counter(f["size"] for f in findings if f.get("status") == 403)
    kept = []
    removed = 0
    for f in findings:
        if f.get("status") == 403 and c403_global[f.get("size")] >= 2:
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
    yr = int(m.group(1))
    num = int(m.group(2))
    return 1999 <= yr <= 2026 and 1 <= num <= 999999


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


def query_osv_for_tech(key, ver=None, limit=5):
    payload = {"package": {"name": key.lower()}}
    if ver:
        payload["version"] = ver
    data = post_json("https://api.osv.dev/v1/query", payload, timeout=6)
    cves = []
    for v in (data or {}).get("vulns") or []:
        for a in [v.get("id", "")] + (v.get("aliases") or []):
            u = str(a).upper()
            if is_valid_cve(u) and u not in cves:
                cves.append(u)
    cves.sort(key=lambda x: tuple(int(p) for p in re.findall(r"\d+", x)), reverse=True)
    return cves[:limit], bool(ver and cves)


def build_cves_and_findings(techs, wp_core, wp_plugins, kev_set):
    cve_rows = []
    for t in techs:
        k = t.get("cve_key")
        if not k:
            continue
        ver = t.get("version")
        cves, exact_ver = query_osv_for_tech(k, ver, limit=5)
        if cves:
            tag = "VER" if exact_ver else "UNVERIFIED-RANGE"
            risk = "HIGH" if any(c in kev_set for c in cves) else ("MEDIUM" if exact_ver else "LOW")
            cve_rows.append({
                "component": f"{t['name']} {ver or ''}".strip(),
                "status_tag": tag,
                "cves": [f"{c}*KEV*" if c in kev_set else c for c in cves],
                "risk": risk,
                "confidence": "HIGH" if exact_ver else "LOW",
                "evidence": f"Detected {t['name']} version={ver or 'unknown'} via response signature",
            })

    if wp_core:
        cves, exact_ver = query_osv_for_tech("wordpress", wp_core, limit=5)
        if cves:
            cve_rows.append({
                "component": f"WordPress {wp_core}",
                "status_tag": "VER" if exact_ver else "UNVERIFIED-RANGE",
                "cves": [f"{c}*KEV*" if c in kev_set else c for c in cves],
                "risk": "HIGH" if any(c in kev_set for c in cves) else "MEDIUM",
                "confidence": "HIGH" if exact_ver else "MEDIUM",
                "evidence": f"WordPress meta generator version {wp_core}",
            })

    for slug, pver in list((wp_plugins or {}).items())[:6]:
        cves, exact_ver = query_osv_for_tech(slug, pver, limit=3)
        if cves:
            cve_rows.append({
                "component": f"WP Plugin {slug} {pver or ''}".strip(),
                "status_tag": "VER" if exact_ver else "UNVERIFIED-RANGE",
                "cves": [f"{c}*KEV*" if c in kev_set else c for c in cves],
                "risk": "MEDIUM" if exact_ver else "LOW",
                "confidence": "MEDIUM" if exact_ver else "LOW",
                "evidence": f"Plugin asset reference wp-content/plugins/{slug}",
            })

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
</style>
</head>
<body>
<h1>Paplikon 7.1 EASM Report: {html.escape(report['domain'])}</h1>
<div class="box">
  <strong>Mode:</strong> {html.escape(report['mode'])} | <strong>Elapsed:</strong> {report['elapsed_seconds']}s<br>
  <strong>TLS:</strong> {html.escape(str(tls.get('version') or 'N/A'))} | <strong>CN:</strong> {html.escape(str(tls.get('cn') or 'N/A'))} | <strong>Issuer:</strong> {html.escape(str(tls.get('issuer') or 'N/A'))} | <strong>Expires in:</strong> {html.escape(exp_disp)}<br>
  <strong>SPF:</strong> {html.escape(str(dns_info.get('spf')))} | <strong>DMARC:</strong> {html.escape(str(dns_info.get('dmarc')))} | <strong>CAA:</strong> {html.escape(', '.join(dns_info.get('caa') or []) or 'None')}
</div>
<h2>Subdomains ({len(sub_rows)})</h2>
<table><tr><th>Host</th><th>Category</th><th>IPs</th><th>Tech</th><th>Source</th></tr>{''.join(sub_rows)}</table>
<h2>Directory & Endpoint Findings ({len(rows_html)})</h2>
<table><tr><th>Host</th><th>URL</th><th>Status</th><th>Risk</th><th>Confidence</th><th>Evidence</th></tr>{''.join(rows_html)}</table>
<h2>CVE & KEV Intelligence ({len(cve_rows_html)})</h2>
<table><tr><th>Component</th><th>Verification</th><th>Risk</th><th>Confidence</th><th>CVEs</th><th>Evidence</th></tr>{''.join(cve_rows_html)}</table>
</body></html>"""
    Path(html_path).write_text(doc, encoding="utf-8")


def write_markdown_report(md_path, report):
    tls = report.get("tls", {})
    exp_val = tls.get("expires_in_days")
    exp_disp = f"{exp_val}d" if exp_val is not None else "N/A"
    lines = [
        f"# Paplikon 7.1 EASM Report: {report['domain']}",
        f"- **Mode:** {report['mode']} | **Elapsed:** {report['elapsed_seconds']}s",
        f"- **TLS:** {tls.get('version') or 'N/A'} | **CN:** {tls.get('cn') or 'N/A'} | **Expires in:** {exp_disp}",
        "",
        "## Subdomains",
        "| Host | Category | IPs | Tech |",
        "|---|---|---|---|",
    ]
    for s in report.get("subdomains", []):
        t_str = ", ".join(x["name"] for x in s.get("techs", [])) or "-"
        lines.append(f"| {s['host']} | {s['category']} | {', '.join(s.get('ips', [])) or '-'} | {t_str} |")

    lines.extend([
        "",
        "## Directory & Endpoint Findings",
        "| URL | Status | Risk | Confidence | Evidence |",
        "|---|---|---|---|---|",
    ])
    for f in report.get("findings", []):
        lines.append(f"| {f['url']} | {f['status']} | {f['risk']} | {f['confidence']} | {f['evidence']} |")

    lines.extend([
        "",
        "## CVE & KEV Intelligence",
        "| Component | Verification | Risk | CVEs |",
        "|---|---|---|---|",
    ])
    for c in report.get("cve_intelligence", []):
        lines.append(f"| {c['component']} | {c['status_tag']} | {c['risk']} | {', '.join(c['cves'])} |")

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
    try:
        r0 = requests.get(f"https://{domain}", headers=UA, timeout=4, verify=False, allow_redirects=True)
        extra_techs = detect_tech_from_response(r0.headers, (r0.text or "")[:120000])
        seen_names = {x["name"] for x in root_techs}
        for et in extra_techs:
            if et["name"] not in seen_names:
                root_techs.append(et)
                seen_names.add(et["name"])
        wp_core, wp_plugins, wp_themes = detect_wordpress_components((r0.text or "")[:120000])
    except Exception:
        pass

    if root_techs:
        print(Fore.MAGENTA + "=== DETECTED TECHNOLOGIES ===")
        for t in root_techs:
            print(Fore.MAGENTA + f"  [{t['category']}] {t['name']}{' ' + t['version'] if t.get('version') else ''}")
        print()

    if wp_core or wp_plugins or wp_themes:
        print(Fore.MAGENTA + "=== WORDPRESS COMPONENTS (strict attribution) ===")
        if wp_core:
            print(Fore.MAGENTA + f"  Core: {wp_core}")
        for slug, ver in sorted(wp_plugins.items()):
            print(Fore.MAGENTA + f"  Plugin: {slug} ({ver if ver else 'ver unknown'})")
        for slug, ver in sorted(wp_themes.items()):
            print(Fore.MAGENTA + f"  Theme: {slug} ({ver if ver else 'ver unknown'})")
        print()

    wpscan_out = run_wpscan_if_requested(domain, args.wpscan)

    cat_counts = Counter(info["category"] for info in resolved_map.values())
    print(Fore.CYAN + f"=== SMART SUBDOMAIN ENGINE ({len(resolved_map)} resolved, wildcard: {len(wildcard_ips)}) ===")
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
    host_cap = 5 if args.mode == "fast" else 25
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
                f_list, noise_cnt = await scan_host_directories_async(session, h, p_list, http_sem)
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
            row = {
                "ip": ip,
                "host": h,
                "asn": asn,
                "ports": db.get("ports", []),
                "vulns": [v for v in (db.get("vulns") or []) if is_valid_cve(v)],
                "score": 40 + min(len(db.get("ports", [])) * 3, 20),
            }
            if is_cf_ip(ip, cf_nets) or is_excluded_origin_asn(asn):
                row["score"] = 5
                weak_cands.append(row)
            else:
                strong_cands.append(row)

    strong_cands.sort(key=lambda x: -x["score"])
    weak_cands.sort(key=lambda x: x["ip"])

    print(Fore.GREEN + f"--- STRONG CANDIDATES (non-CF-edge) ({len(strong_cands)}) ---")
    for oc in strong_cands[:15]:
        print(Fore.GREEN + f"  {oc['ip']:16} [score:{oc['score']:3}] host={oc['host']} | {oc['asn']} | ports={oc['ports'][:8]}")
    if weak_cands:
        print(Fore.YELLOW + f"--- WEAK / CF-EDGE / OTHER ({len(weak_cands)}) ---")
        for fc in weak_cands[:10]:
            print(Fore.YELLOW + f"  {fc['ip']:16} [filtered] host={fc['host']} | {fc['asn']} | ports={fc['ports'][:8]}")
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
