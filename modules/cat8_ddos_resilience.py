import time
import requests
from modules.cat1_core_recon import norm_url, UA

def tool_47_ddos_resilience_auditor(url):
    t0 = time.time()
    r = requests.get(url, timeout=8, headers=UA)
    ms = round((time.time() - t0) * 1000, 1)
    cache = r.headers.get("CF-Cache-Status") or r.headers.get("X-Cache") or r.headers.get("Cache-Control", "None")
    rate_hdrs = [h for h in r.headers if "ratelimit" in h.lower() or "retry-after" in h.lower()]
    return f"TTFB: `{ms}ms` | Edge Cache: `{cache}` | Rate-Limit Headers: `{rate_hdrs if rate_hdrs else ['Not advertised']}`"

def tool_48_dos_timeout_header_auditor(url):
    r = requests.get(url, timeout=8, headers={"Connection": "keep-alive", **UA})
    conn = r.headers.get("Connection", "Default")
    ka = r.headers.get("Keep-Alive", "Not specified")
    return f"Connection Header: `{conn}` | Keep-Alive Policy: `{ka}`"

def run_cat8(target):
    url = norm_url(target)
    tasks = [
        ("#47 DDoS Edge Caching & Rate-Limit Auditor", lambda: tool_47_ddos_resilience_auditor(url)),
        ("#48 DoS Keep-Alive & Timeout Header Auditor", lambda: tool_48_dos_timeout_header_auditor(url)),
    ]
    lines = ["## 🌀 Category 8: DDoS & DoS Resilience Auditors (Tools #47–#48)"]
    for name, fn in tasks:
        try:
            lines.append(f"- **{name}:** {fn()}")
        except Exception as e:
            lines.append(f"- **{name}:** Info/Skip (`{e}`)")
    return "\n".join(lines) + "\n"
