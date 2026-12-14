import sys
from datetime import datetime, timezone
from modules.cat1_core_recon import run_cat1
from modules.cat2_network_recon import run_cat2    
from modules.cat3_blue_team import run_cat3
from modules.cat4_forensics_codec import run_cat4
from modules.cat5_threat_intel import run_cat5
from modules.cat6_bug_bounty import run_cat6
from modules.cat7_android_re import run_cat7
from modules.cat8_ddos_resilience import run_cat8
from modules.cat9_web_audits import run_cat9

CATEGORIES = {
    "1": ("Core Recon & OSINT (#01-#12)", run_cat1),
    "2": ("Network & Passive Recon (#13-#18)", run_cat2),
    "3": ("Threat Intel & Blue Team (#19-#22)", run_cat3),
    "4": ("Forensics, API & Codec (#23-#28)", run_cat4),
    "5": ("Secrets, APK & Threat Intel (#29-#35)", run_cat5),
    "6": ("Bug Bounty Recon & Triage (#36-#40)", run_cat6),
    "7": ("Android Reverse Engineering (#41-#46)", run_cat7),
    "8": ("DDoS & DoS Resilience (#47-#48)", run_cat8),
    "9": ("Web Application & Auth Audits (#49-#54)", run_cat9),
}

def main():
    args = sys.argv[1:]
    target = args[0].strip() if args and not args[0].startswith("--") else ""
    cat_filter = None

    if "--cat" in args:
        idx = args.index("--cat")
        if idx + 1 < len(args):
            cat_filter = args[idx + 1].strip()

    if not target:
        target = input("➡️ Authorized Target Domain/URL (default: scanme.nmap.org): ").strip() or "scanme.nmap.org"

    selected = [CATEGORIES[cat_filter]] if cat_filter in CATEGORIES else list(CATEGORIES.values())
    print(f"\n🛡️ DIG-ONE Modular Suite | Target: {target} | Modules Running: {len(selected)}\n")

    header = (
        f"# 🛡️ DIG-ONE Full Security Audit Report\n"
        f"- **Target:** `{target}`\n"
        f"- **Generated (UTC):** `{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}`\n\n---\n"
    )

    results = [header]
    for title, runner in selected:
        print(f"[*] Running {title}...")
        results.append(runner(target))

    final_report = "\n".join(results)
    with open("full_54_tools_report.md", "w", encoding="utf-8") as f:
        f.write(final_report)

    print("\n" + final_report)
    print("✅ Completed! Full report saved to: full_54_tools_report.md")

if __name__ == "__main__":
    main()
