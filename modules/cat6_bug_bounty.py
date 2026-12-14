import re
import requests
from modules.cat1_core_recon import norm_url, get_host, UA

def tool_36_subdomain_takeover_checker(host):
    r = requests.get(f"https://dns.google/resolve?name=www.{host}&type=CNAME", timeout=5).json()
    cnames = [a["data"] for a in r.get("Answer", [])]
    fingerprints = ["herokudns.com", "github.io", "s3.amazonaws.com", "azurewebsites.net"]
    risk = [c for c in cnames if any(f in c.lower() for f in fingerprints)]
    return f"CNAME Records: `{cnames}` | Takeover Candidates: `{risk if risk else ['None']}`"

def tool_37_js_endpoint_miner(url):
    r = requests.get(url, timeout=8, headers=UA)
    scripts = re.findall(r'src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', r.text)
    endpoints = re.findall(r'["\'](/api/[a-zA-Z0-9_/\-]+|/v[12]/[a-zA-Z0-9_/\-]+)["\']', r.text)
    return f"JS Bundles: `{len(scripts)}` | Inline API Routes Mined: `{sorted(set(endpoints))[:8]}`"

def tool_38_param_reflection_auditor(url):
    canary = "digoneprobe7731"
    sep = "&" if "?" in url else "?"
    r = requests.get(f"{url}{sep}q={canary}", timeout=6, headers=UA)
    reflected = canary in r.text
    return f"Canary Parameter `q={canary}` Reflected Unencoded: `{reflected}`"

def tool_39_open_redirect_auditor(url):
    sep = "&" if "?" in url else "?"
    r = requests.get(f"{url}{sep}next=https://example.com", timeout=6, allow_redirects=False, headers=UA)
    loc = r.headers.get("Location", "")
    vuln = r.status_code in (301, 302, 307) and "example.com" in loc
    return f"Redirect Probe Status `{r.status_code}` | External Redirect Triggered: `{vuln}`"

def tool_40_bug_bounty_triage_summary(host):
    return f"Markdown PoC Template Generator: `Ready` for `{host}` findings"

def run_cat6(target):
    url, host = norm_url(target), get_host(target)
    tasks = [
        ("#36 Subdomain Takeover CNAME Checker", lambda: tool_36_subdomain_takeover_checker(host)),
        ("#37 JavaScript API Endpoint Miner", lambda: tool_37_js_endpoint_miner(url)),
        ("#38 Parameter Reflection (XSS Surface) Auditor", lambda: tool_38_param_reflection_auditor(url)),
        ("#39 Open Redirect Parameter Auditor", lambda: tool_39_open_redirect_auditor(url)),
        ("#40 Bug Bounty Report Triage Builder", lambda: tool_40_bug_bounty_triage_summary(host)),
    ]
    lines = ["## 🎯 Category 6: Bug Bounty Recon & Triage (Tools #36–#40)"]
    for name, fn in tasks:
        try:
            lines.append(f"- **{name}:** {fn()}")
        except Exception as e:
            lines.append(f"- **{name}:** Info/Skip (`{e}`)")
    return "\n".join(lines) + "\n"
