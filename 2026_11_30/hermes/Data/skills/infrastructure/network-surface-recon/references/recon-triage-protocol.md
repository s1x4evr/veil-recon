# Recon Result Triage Protocol (Service Scan Output Classification)

Use whenever the scanner returns product/version/banner/OS metadata (`service_fingerprint`, `nmap`, `httpx`). Goal: emit verifiable findings without false-positive CVE dumps on backported LTS packages.

## 1. Service Status Taxonomy
- **CONFIRMED VULNERABLE** — only when (a) the exact distro build string is recovered AND the vendor/distro security tracker flags that build, or (b) active behavior proves an exposure (unauthenticated admin/DB endpoint, open directory listing).
- **UNVERIFIED / EXPOSURE** — only an upstream major/minor version is visible (e.g., `OpenSSH 8.9p1`, `nginx 1.18.0`) while the distro suffix is hidden. Upstream CVE matching is indicative (`ASSUMED`) pending local package verification.
- **HARDENING DEFECT** — version/banner disclosure in headers (`Server`, `X-Powered-By`), missing security headers (`HSTS`, `CSP`), or unnecessary internal services exposed externally.
- **SECURE / MINIMAL** — version banners hidden, non-essential ports closed/filtered, modern TLS protocols/ciphers.

## 2. Distro-Tracker Matching Algorithm
```text
Input: Product, Version, ExtraInfo, OS
         │
         ▼
Distro determined?
  ├─ YES (Ubuntu/Debian/RHEL/Alpine) ─► 1. Identify release codename (e.g., Ubuntu 22.04/24.04)
  │                                      2. Check distro security tracker:
  │                                         - Ubuntu → [ubuntu.com/security/notices](https://ubuntu.com/security/notices) (USN)
  │                                         - Debian → security-tracker.debian.org (DSA)
  └─ NO (generic Linux / proprietary) ─► Use NVD/EPSS (`enrich_cve`) and label:
                                          "Upstream-only advisory. Vendor patches unverified."
```

## 3. Report Sections & Owner Follow-up
1. **Perimeter facts** — open ports and raw banners (facts only).
2. **Config / architectural defects** — exposed management/DB ports, version leaks, weak headers/TLS.
3. **Vulnerabilities pending verification** — mapped to specific USN/DSA or `enrich_cve` (EPSS/KEV), never raw unverified `vulners` dumps.
- When distro suffix is hidden, provide the exact local verification command for the owner:
  - Debian/Ubuntu: `dpkg -l <package>` or `apt-cache policy <package>`
  - RHEL/Alma/Rocky: `rpm -q <package>`
