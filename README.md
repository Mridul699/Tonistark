# 🛡️ DIG-ONE — Modular 54-Tools Cybersecurity & Recon Suite

**DIG-ONE** ek standalone, zero-API-key Python cybersecurity toolkit hai jismein **54 security auditing, OSINT, network recon, bug bounty, aur Android inspection tools** ko **9 modular categories** mein organize kiya gaya hai. Ise bina kisi paid API key ke seedha **Termux (Android)**, **Linux/Kali**, ya **GitHub Actions** par chalaya ja sakta hai.

---

## ⚙️ DIG-ONE Kya Kaam Karta Hai? (Key Features)
* **One-Click Full Audit:** Ek hi command mein target domain/URL par sabhi **54 tools** sequentially run hote hain.
* **Category-Wise Scanning:** `--cat` flag ka use karke aap sirf kisi ek specific category (jaise sirf Bug Bounty ya Network Recon) ke tools bhi chala sakte hain.
* **Zero API Key Required:** Saare tools public DNS, sockets, HTTP headers, SSL/TLS, aur open endpoints ka use karte hain—kisi external API key ki zaroorat nahi padti.
* **Auto Markdown Report:** Scan poora hone par saare results ek structured report file (**`full_54_tools_report.md`**) mein apne aap save ho jaate hain.

---

## 📱 Termux (Android) Installation & Run Process

Apne Android phone mein **Termux** app kholein aur neeche diye gaye steps follow karein:

### Step 1: Packages Update Aur System Tools Install Karein
```bash
pkg update -y && pkg upgrade -y && pkg install git python nmap whois -y
```

### Step 2: Repository Clone Karein Aur Folder Kholein
```bash
git clone [https://github.com/Mridul699/Tonistark.git](https://github.com/Mridul699/Tonistark.git) && cd Tonistark
```

### Step 3: Python Dependencies Install Karein
```bash
pip install -r requirements.txt
```

### Step 4: Toolkit Run Karein
* **Sabhi 54 tools ek saath chalane ke liye:**
  ```bash
  python main.py scanme.nmap.org
  ```
* **Sirf kisi ek category (1 se 9) ke tools chalane ke liye:**
  ```bash
  python main.py scanme.nmap.org --cat 6
  ```
* **Generated report ko phone ke Downloads folder mein save karne ke liye:**
  ```bash
  termux-setup-storage && cp full_54_tools_report.md ~/storage/downloads/
  ```

---

## 💻 Linux / Kali / Ubuntu Installation Process

```bash
sudo apt update && sudo apt install -y git python3 python3-pip nmap whois
git clone [https://github.com/Mridul699/Tonistark.git](https://github.com/Mridul699/Tonistark.git) && cd Tonistark
pip3 install -r requirements.txt
python3 main.py scanme.nmap.org
```

---

## ☁️ GitHub Actions (Cloud) Par Kaise Chalayein?
1. Is repository ke upar **`Actions`** tab par click karein.
2. Left sidebar se **`DIG-ONE 54-Tools Direct Runner`** chunein.
3. **`Run workflow`** par click karein, authorized target domain daalein (default: `scanme.nmap.org`), aur green **`Run workflow`** button dabayein.
4. Run complete hone par neeche **Artifacts** section se **`full_54_tools_report.md`** download karein.

---

## 🗂️ Repository Structure

```text
Tonistark/
├── main.py                      # Master Runner (All 54 tools ya --cat filter)
├── requirements.txt             # Python dependencies (requests, beautifulsoup4)
├── README.md                    # Complete documentation & usage guide
└── modules/
    ├── __init__.py
    ├── cat1_core_recon.py       # Tools #01 – #12
    ├── cat2_network_recon.py    # Tools #13 – #18
    ├── cat3_blue_team.py        # Tools #19 – #22
    ├── cat4_forensics_codec.py  # Tools #23 – #28
    ├── cat5_threat_intel.py     # Tools #29 – #35
    ├── cat6_bug_bounty.py       # Tools #36 – #40
    ├── cat7_android_re.py       # Tools #41 – #46
    ├── cat8_ddos_resilience.py  # Tools #47 – #48
    └── cat9_web_audits.py       # Tools #49 – #54
```

---

## 🛠️ Complete List of All 54 Tools (Category-Wise)

### 🔍 Category 1: Core Recon & OSINT (`modules/cat1_core_recon.py` — `--cat 1`)
| # | Tool Name | Kaam (Functionality) |
| :--- | :--- | :--- |
| **#01** | **Web Scraper** | Webpage title, status code, links aur forms count nikalta hai. |
| **#02** | **Security Headers Auditor** | CSP, HSTS, X-Frame-Options aur baaki security headers check karta hai. |
| **#03** | **OSINT IP & rDNS** | Domain ka IPv4 address aur Reverse DNS (PTR) record resolve karta hai. |
| **#04** | **Top Port Scanner** | Common network ports (21, 22, 80, 443, 3306, 8080, etc.) scan karta hai. |
| **#05** | **SSL/TLS Checker** | SSL certificate issuer, expiry date aur TLS protocol version verify karta hai. |
| **#06** | **Tech Stack Detector** | Server software, CMS (WordPress), CDN aur frontend frameworks pehchanta hai. |
| **#07** | **Subdomain Bruteforcer** | Common subdomains (`www`, `api`, `dev`, `admin`, `mail`) enumerate karta hai. |
| **#08** | **Netcat Banner Grabber** | Open ports se service banners fetch karta hai. |
| **#09** | **Static File Analyzer** | File size, Shannon entropy aur printable ASCII strings calculate karta hai. |
| **#10** | **YARA Pattern Scanner** | Obfuscated JS, hidden iframes aur suspicious shell patterns scan karta hai. |
| **#11** | **Hash Digest Analyzer** | Target digest aur SHA-256 hash verification karta hai. |
| **#12** | **Report Formatter** | Sabhi findings ko structured Markdown report mein compile karta hai. |

### 🌐 Category 2: Advanced Network & Passive Recon (`modules/cat2_network_recon.py` — `--cat 2`)
| # | Tool Name | Kaam (Functionality) |
| :--- | :--- | :--- |
| **#13** | **Sensitive Dir Fuzzer** | `robots.txt`, `.env`, `.git/HEAD`, `admin`, aur `phpinfo.php` jaise paths check karta hai. |
| **#14** | **DNS & Email Auditor** | DNS (`A`, `MX`, `NS`, `TXT`) records aur SPF spoof protection audit karta hai. |
| **#15** | **NVD CVE Lookup** | Detected server banner ke base par NVD database se known CVEs search karta hai. |
| **#16** | **CORS & HTTP Methods** | `Access-Control-Allow-Origin` policy aur allowed HTTP methods check karta hai. |
| **#17** | **crt.sh Passive Subdomains** | Certificate Transparency logs se passive subdomains list karta hai. |
| **#18** | **Nmap & Whois Wrapper** | System par installed `nmap` aur `whois` se service aur registrar details nikalta hai. |

### 🛡️ Category 3: Threat Intelligence & Blue Team Defense (`modules/cat3_blue_team.py` — `--cat 3`)
| # | Tool Name | Kaam (Functionality) |
| :--- | :--- | :--- |
| **#19** | **C2 Beacon Detector** | Suspicious ports aur empty-200 HTTP beacon anomalies analyze karta hai. |
| **#20** | **Exploit Surface Auditor** | High-risk administrative ports (FTP, Telnet, SMB, RDP) ka exposure check karta hai. |
| **#21** | **Mobile IOC Checker** | Webpage par direct `.apk` sideload links aur mobile threat indicators dhoondhta hai. |
| **#22** | **Wi-Fi Security Auditor** | Local wireless interface aur Termux Wi-Fi telemetry status check karta hai. |

### 🔬 Category 4: Forensics, API & Decoding Suite (`modules/cat4_forensics_codec.py` — `--cat 4`)
| # | Tool Name | Kaam (Functionality) |
| :--- | :--- | :--- |
| **#23** | **JWT Token Inspector** | Response mein exposed JSON Web Tokens (JWT) detect aur decode karta hai. |
| **#24** | **Media & EXIF Inspector** | Embedded image assets list aur inspect karta hai. |
| **#25** | **Wayback Machine Lookup** | Internet Archive se domain ke purane historical snapshots fetch karta hai. |
| **#26** | **security.txt Auditor** | RFC 9116 vulnerability disclosure policy (`/.well-known/security.txt`) check karta hai. |
| **#27** | **Base64 & Hex Codec** | Forensic encoding/decoding (Base64 aur Hex) perform karta hai. |
| **#28** | **Full Domain Pipeline** | Core DNS, HTTP, TLS aur Archive checks ki integrity verify karta hai. |

### 🕵️‍♂️ Category 5: Secrets, APK & Threat Intel (`modules/cat5_threat_intel.py` — `--cat 5`)
| # | Tool Name | Kaam (Functionality) |
| :--- | :--- | :--- |
| **#29** | **APK Static Auditor** | Local `.apk` archive ke DEX files aur native `.so` libraries inspect karta hai. |
| **#30** | **Typosquatting Auditor** | Phishing lookalike domains (`-login`, `-secure`, `-verify`) ka registration check karta hai. |
| **#31** | **Secret Leak Scanner** | Source code mein exposed Google API keys, AWS keys, aur private keys scan karta hai. |
| **#32** | **IP ASN & Threat Intel** | Server IP ki country, ISP, hosting/datacenter aur proxy status check karta hai. |
| **#33** | **WAF Detector** | Cloudflare, Akamai, AWS CloudFront, Imperva aur Sucuri WAF signatures pehchanta hai. |
| **#34** | **TLS Cipher Auditor** | Active TLS cipher suite aur encryption key strength (bits) check karta hai. |
| **#35** | **Log Anomaly Engine** | Server logs mein SQLi, XSS aur directory traversal signatures detect karta hai. |

### 🎯 Category 6: Bug Bounty Recon & Triage (`modules/cat6_bug_bounty.py` — `--cat 6`)
| # | Tool Name | Kaam (Functionality) |
| :--- | :--- | :--- |
| **#36** | **Subdomain Takeover** | Dangling CNAME records (GitHub Pages, Heroku, S3, Azure) check karta hai. |
| **#37** | **JS Endpoint Miner** | JavaScript bundles aur inline `/api/` routes extract karta hai. |
| **#38** | **Param Reflection Auditor** | URL query parameters mein unencoded reflection (XSS surface) test karta hai. |
| **#39** | **Open Redirect Auditor** | Redirect parameters (`?next=`) par external URL redirection check karta hai. |
| **#40** | **Bug Bounty Triage Builder** | Findings ke liye Markdown PoC report structure taiyar karta hai. |

### 📱 Category 7: Android Reverse Engineering (`modules/cat7_android_re.py` — `--cat 7`)
| # | Tool Name | Kaam (Functionality) |
| :--- | :--- | :--- |
| **#41** | **JADX Decompiler Wrapper** | Local environment mein `jadx` CLI availability aur decompilation readiness check karta hai. |
| **#42** | **APKTool Unpacker** | `apktool` resource aur `AndroidManifest.xml` inspection readiness verify karta hai. |
| **#43** | **Dex2Jar Inspector** | `d2j-dex2jar` bytecode conversion environment check karta hai. |
| **#44** | **ADB Device Auditor** | Connected Android devices aur USB debugging state (`adb devices`) check karta hai. |
| **#45** | **Drozer IPC Auditor** | Exported Android components auditing ke liye `drozer` availability check karta hai. |
| **#46** | **ProxyDroid Traffic Auditor** | System `HTTP_PROXY` environment variables aur MITM proxy routing verify karta hai. |

### 🌀 Category 8: DDoS & DoS Resilience (`modules/cat8_ddos_resilience.py` — `--cat 8`)
| # | Tool Name | Kaam (Functionality) |
| :--- | :--- | :--- |
| **#47** | **DDoS Resilience Auditor** | Response TTFB latency, edge CDN caching (`CF-Cache-Status`) aur rate-limit headers check karta hai. |
| **#48** | **DoS Timeout Auditor** | Server ke `Connection` aur `Keep-Alive` header policies inspect karta hai. |

### 🛡️ Category 9: Web Application & Auth Audits (`modules/cat9_web_audits.py` — `--cat 9`)
| # | Tool Name | Kaam (Functionality) |
| :--- | :--- | :--- |
| **#49** | **Auth & CAPTCHA Auditor** | Login forms par CAPTCHA aur brute-force mitigation presence check karta hai. |
| **#50** | **Boundary Fuzz Auditor** | Out-of-bounds parameter input par server response behavior probe karta hai. |
| **#51** | **SQLi Error Surface Auditor** | Query parameters par verbose SQL database error leaks check karta hai. |
| **#52** | **Cookie Security Auditor** | Session cookies par `Secure` aur `HttpOnly` security flags audit karta hai. |
| **#53** | **API Schema Scanner** | Exposed `swagger.json`, `openapi.json`, `graphql`, aur OIDC configs scan karta hai. |
| **#54** | **Admin & Staging Auditor** | Exposed `/staging/`, `/dev/`, `/backup/`, aur `/dashboard/` directories check karta hai. |

---

## ⚠️ Legal Disclaimer
**DIG-ONE** sirf educational purposes, authorized security auditing, aur in-scope bug bounty reconnaissance ke liye banaya gaya hai. Kisi bhi domain ya server ko scan karne se pehle uske owner ki explicit permission zaroor lein.
