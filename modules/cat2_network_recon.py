import shutil, subprocess
import requests
from modules.cat1_core_recon import norm_url, get_host, UA

def tool_13_dir_fuzzer(url):
    paths = ["robots.txt", "sitemap.xml", ".env", ".git/HEAD", "admin", "login", "backup.zip", "phpinfo.php"]
    found = []
    for p in paths:
        try:
            r = requests.get(f"{url.rstrip('/')}/{p}", timeout=4, allow_redirects=False, headers=UA)
            if r.status_code in (200, 301, 302, 403):
                found.append(f"/{p} [{r.status_code}]")
        except Exception:
            pass
    return f"Discovered Endpoints: `{found}`"

def tool_14_dns_email_auditor(host):
    out = {}
    for rt in ["A", "MX", "NS", "TXT"]:
        r = requests.get(f"https://dns.google/resolve?name={host}&type={rt}", timeout=5).json()
        out[rt] = [a["data"] for a in r.get("Answer", [])][:3]
    has_spf = any("v=spf1" in t.lower() for t in out.get("TXT", []))
    return f"SPF Configured: `{has_spf}` | Records: `{out}`"

def tool_15_cve_lookup(url):
    r = requests.head(url, timeout=6, headers=UA)
    srv = r.headers.get("Server", "")
    if not srv:
        return "Server banner hidden; no direct CPE version exposed."
    keyword = srv.split("/")[0]
    api = requests.get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword}&resultsPerPage=3", timeout=8)
    if api.status_code == 200:
        cves = [v["cve"]["id"] for v in api.json().get("vulnerabilities", [])]
        return f"Server `{srv}` -> Recent NVD References: `{cves}`"
    return f"Server `{srv}` -> NVD query status `{api.status_code}`"

def tool_16_cors_http_auditor(url):
    r = requests.options(url, headers={"Origin": "https://untrusted-audit.example", **UA}, timeout=6)
    acao = r.headers.get("Access-Control-Allow-Origin", "Not Set")
    acac = r.headers.get("Access-Control-Allow-Credentials", "Not Set")
    allow = r.headers.get("Allow", "Not Advertised")
    return f"ACAO: `{acao}` | Credentials: `{acac}` | Allowed Methods: `{allow}`"

def tool_17_crtsh_subdomains(host):
    r = requests.get(f"https://crt.sh/?q=%25.{host}&output=json", timeout=8)
    if r.status_code != 200:
        return f"crt.sh returned HTTP `{r.status_code}`"
    subs = sorted({item["name_value"].splitlines()[0].lstrip("*.") for item in r.json()})[:10]
    return f"Passive CT Subdomains (Top 10): `{subs}`"

def tool_18_nmap_whois_wrapper(host):
    res = []
    if shutil.which("nmap"):
        out = subprocess.check_output(["nmap", "-F", "--open", host], timeout=25, text=True)
        open_lines = [l.strip() for l in out.splitlines() if "/tcp" in l and "open" in l]
        res.append(f"Nmap Open Services: `{open_lines}`")
    else:
        res.append("Nmap binary not installed")
    if shutil.which("whois"):
        w = subprocess.check_output(["whois", host], timeout=12, text=True, errors="ignore")
        org = [l.strip() for l in w.splitlines() if any(k in l.lower() for k in ["registrar:", "orgname:", "creation date:"])][:3]
        res.append(f"Whois Summary: `{org}`")
    return " | ".join(res)

def run_cat2(target):
    url, host = norm_url(target), get_host(target)
    tasks = [
        ("#13 Sensitive Directory Fuzzer", lambda: tool_13_dir_fuzzer(url)),
        ("#14 DNS & Email Spoof Auditor", lambda: tool_14_dns_email_auditor(host)),
        ("#15 NVD CVE Lookup", lambda: tool_15_cve_lookup(url)),
        ("#16 CORS & HTTP Methods Auditor", lambda: tool_16_cors_http_auditor(url)),
        ("#17 crt.sh Passive Subdomains", lambda: tool_17_crtsh_subdomains(host)),
        ("#18 Nmap & Whois System Wrapper", lambda: tool_18_nmap_whois_wrapper(host)),
    ]
    lines = ["## 🌐 Category 2: Advanced Network & Passive Recon (Tools #13–#18)"]
    for name, fn in tasks:
        try:
            lines.append(f"- **{name}:** {fn()}")
        except Exception as e:
            lines.append(f"- **{name}:** Info/Skip (`{e}`)")
    return "\n".join(lines) + "\n"
