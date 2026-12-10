<img width="1652" height="648" alt="Screenshot 2026-12-10 162503" src="https://github.com/user-attachments/assets/e5a80eec-026b-4121-88f1-e61d885ebb61" />
# Paplikon OSINT Framework

Paplikon is a Python-based asynchronous reconnaissance tool designed to automate the initial information-gathering phase of penetration testing.

I built it to make external attack surface discovery easier and bring different reconnaissance tasks together in one place. It focuses on subdomain enumeration, directory discovery, technology detection and origin IP investigation.

### Features

- **Origin IP Discovery:** Checks DNS records, SSL certificates, mail records and discovered subdomains for possible origin IP addresses behind Cloudflare and other CDN/WAF services.
- **Subdomain Enumeration:** Collects subdomains from passive sources such as crt.sh, URLScan and HackerTarget, then combines them with wordlists and smart permutations.
- **Directory Discovery:** Searches for common directories, admin panels, configuration files and backup paths. Filters soft-404 responses and duplicate results to reduce noise.
- **Technology Detection:** Identifies technologies such as WordPress, PHP, Nginx and other components running on the target.
- **CVE/KEV Checks:** Compares detected software versions against known vulnerabilities and the CISA Known Exploited Vulnerabilities (KEV) catalog.
- **Reporting:** Supports JSON, HTML and Markdown reports.

### Installation

Install the required Python packages:

```bash
pip install aiohttp aiodns colorama requests packaging tldextract rich orjson dnspython
```

### Usage

Basic scan:

```bash
python3 paplikon.py -d example.com
```

Fast scan:

```bash
python3 paplikon.py -d example.com --mode fast
```

Deep scan:

```bash
python3 paplikon.py -d example.com --mode deep
```

For all available options:

```bash
python3 paplikon.py --help
```

### Disclaimer

Paplikon is intended for educational purposes and authorized security testing only. Do not scan systems without permission. The author is not responsible for any misuse of this tool. Always make sure you have authorization before testing a target.

**Author:** Alikhan Alikhanli
