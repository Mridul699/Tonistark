import re
import requests
from modules.cat1_core_recon import norm_url, UA

def tool_49_hydra_auth_hardening_auditor(url):
    r = requests.get(url, timeout=8, headers=UA)
    has_pw = bool(re.search(r'type=["\']password["\']', r.text, re.I))
    has_captcha = any(k in r.text.lower() for k in ["recaptcha", "hcaptcha", "turnstile", "captcha"])
    return f"Password Form on Landing: `{has_pw}` | CAPTCHA Protection Detected: `{has_captcha}`"

def tool_50_intruder_boundary_auditor(url):
    sep = "&" if "?" in url else "?"
    r = requests.get(f"{url}{sep}audit_id=999999999", timeout=6, headers=UA)
    return f"Boundary Probe (`audit_id=999999999`) -> HTTP `{r.status_code}` | Size: `{len(r.content)}B`"

def tool_51_sqli_error_surface_auditor(url):
    sep = "&" if "?" in url else "?"
    r = requests.get(f"{url}{sep}id=1'", timeout=6, headers=UA)
    sql_errs = ["sql syntax", "mysql_fetch", "ora-01756", "postgresql", "sqlite3.operationalerror"]
    leaked = [e for e in sql_errs if e in r.text.lower()]
    return f"Verbose DB Error Leak on Single-Quote Probe: `{leaked if leaked else ['Clean (No raw SQL errors)']}`"

def tool_52_cookie_security_auditor(url):
    r = requests.get(url, timeout=8, headers=UA)
    if not r.cookies:
        return "No Set-Cookie headers issued on initial GET"
    details = []
    for c in r.cookies:
        httponly = c.has_nonstandard_attr("HttpOnly") or "httponly" in str(c._rest).lower()
        details.append(f"{c.name} [Secure={c.secure}, HttpOnly={httponly}]")
    return f"Cookie Flags: `{details}`"

def tool_53_vhost_api_artifact_scanner(url):
    artifacts = ["swagger.json", "openapi.json", "graphql", ".well-known/openid-configuration"]
    found = []
    for a in artifacts:
        try:
            r = requests.get(f"{url.rstrip('/')}/{a}", timeout=4, headers=UA)
            if r.status_code == 200:
                found.append(f"/{a}")
        except Exception:
            pass
    return f"Exposed API Specs/Schemas: `{found if found else ['None']}`"

def tool_54_dirb_admin_staging_auditor(url):
    dirs = ["staging/", "dev/", "backup/", "old/", "test/", "dashboard/"]
    found = []
    for d in dirs:
        try:
            r = requests.get(f"{url.rstrip('/')}/{d}", timeout=4, allow_redirects=False, headers=UA)
            if r.status_code in (200, 301, 302, 403):
                found.append(f"/{d} ({r.status_code})")
        except Exception:
            pass
    return f"Staging/Admin Paths: `{found if found else ['None exposed']}`"

def run_cat9(target):
    url = norm_url(target)
    tasks = [
        ("#49 Auth & CAPTCHA Hardening Auditor", lambda: tool_49_hydra_auth_hardening_auditor(url)),
        ("#50 Boundary & Parameter Fuzz Auditor", lambda: tool_50_intruder_boundary_auditor(url)),
        ("#51 SQLi Error Surface Auditor", lambda: tool_51_sqli_error_surface_auditor(url)),
        ("#52 Cookie Security Flags Auditor", lambda: tool_52_cookie_security_auditor(url)),
        ("#53 API Schema & VHost Artifact Scanner", lambda: tool_53_vhost_api_artifact_scanner(url)),
        ("#54 Admin & Staging Wordlist Auditor", lambda: tool_54_dirb_admin_staging_auditor(url)),
    ]
    lines = ["## 🛡️ Category 9: Web Application & Auth Audits (Tools #49–#54)"]
    for name, fn in tasks:
        try:
            lines.append(f"- **{name}:** {fn()}")
        except Exception as e:
            lines.append(f"- **{name}:** Info/Skip (`{e}`)")
    return "\n".join(lines) + "\n"
