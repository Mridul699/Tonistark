import socket, shutil, subprocess
import requests
from modules.cat1_core_recon import norm_url, get_host, UA

def tool_19_c2_beacon_detector(url):
    r = requests.get(url, timeout=8, headers=UA)
    suspicious_ports = any(f":{p}" in url for p in [4444, 1337, 8444, 6667])
    empty_200 = (r.status_code == 200 and len(r.content) == 0)
    score = "High Risk" if (suspicious_ports or empty_200) else "Clean / Standard Web Response"
    return f"Beacon Heuristic: `{score}` (Payload Size: `{len(r.content)}B`)"

def tool_20_exploit_surface_auditor(host):
    risky_ports = {21: "FTP (Cleartext)", 23: "Telnet (Unencrypted)", 445: "SMB (Lateral Movement)", 3389: "RDP (Bruteforce Target)"}
    exposed = []
    for p, desc in risky_ports.items():
        try:
            with socket.create_connection((host, p), timeout=1.0):
                exposed.append(f"{p}: {desc}")
        except Exception:
            pass
    return f"High-Risk Administrative Ports Exposed: `{exposed if exposed else ['None detected']}`"

def tool_21_mobile_ioc_checker(url):
    r = requests.get(url, timeout=8, headers=UA)
    apk_links = [w for w in r.text.split('"') if w.lower().endswith(".apk")]
    return f"Direct APK Downloads / Sideload Links Found: `{apk_links[:5] if apk_links else ['None']}`"

def tool_22_wifi_security_auditor():
    if shutil.which("termux-wifi-connectioninfo"):
        out = subprocess.check_output(["termux-wifi-connectioninfo"], timeout=5, text=True)
        return f"Termux Wi-Fi Telemetry: `{out.strip()[:180]}`"
    if shutil.which("iwconfig"):
        out = subprocess.check_output(["iwconfig"], stderr=subprocess.DEVNULL, timeout=5, text=True)
        return f"Linux Wireless Interface: `{out.splitlines()[0] if out else 'No wireless interface'}`"
    return "Cloud/Container Environment: No physical Wi-Fi radio attached"

def run_cat3(target):
    url, host = norm_url(target), get_host(target)
    tasks = [
        ("#19 C2 Beacon Detector", lambda: tool_19_c2_beacon_detector(url)),
        ("#20 Exploit Surface Auditor", lambda: tool_20_exploit_surface_auditor(host)),
        ("#21 Mobile IOC & Sideload Checker", lambda: tool_21_mobile_ioc_checker(url)),
        ("#22 Wi-Fi Security Posture Auditor", tool_22_wifi_security_auditor),
    ]
    lines = ["## 🛡️ Category 3: Threat Intelligence & Blue Team Defense (Tools #19–#22)"]
    for name, fn in tasks:
        try:
            lines.append(f"- **{name}:** {fn()}")
        except Exception as e:
            lines.append(f"- **{name}:** Info/Skip (`{e}`)")
    return "\n".join(lines) + "\n"
