# Endpoint Security Audit & Hardening Toolkit

A cross-platform **Python** endpoint security auditing, risk classification, and hardening automation toolkit with a **Next.js / TypeScript** security posture dashboard, **SQLite** scan history tracking, **JIRA REST API** ticketing integration, **Ansible** remediation playbook, **Docker** support, and **GitHub Actions CI/CD**.

Built by **Lasya Tirumamidi** (B.S. Cybersecurity Analytics & Operations, Penn State | CompTIA Security+ SY0-701).

---

## Key Capabilities

| Audit Domain | What It Inspects | Framework Mapping |
|---|---|---|
| **Patching & Updates** | Auto-update settings, critical security patches, pending `apt`/`dnf`/Windows HotFix updates | CIS 7.3 / NIST SI-2 |
| **Firewall Configuration** | macOS Application Firewall & Stealth Mode, Linux `ufw`/`firewalld`, Windows Defender Firewall | CIS 4.4 / NIST SC-7 |
| **Disk Encryption** | FileVault (macOS), LUKS/`dm-crypt` (Linux), BitLocker (Windows) | CIS 3.6 / NIST SC-28 |
| **Administrative Privileges** | Excessive local admins, root account status, non-root UID 0 accounts, `NOPASSWD` sudoers | CIS 5.4 / NIST AC-6 |
| **Authentication & Network** | Screen lock enforcement, SSH `PermitRootLogin`, password policies, risky listening TCP/IP ports (`21`, `23`, `445`, `3389`) | CIS 4.3, 4.8, 5.2 / NIST AC-11, CM-7 |

### Architecture

```text
+---------------------------+       +---------------------------+
|   Python Audit Engine     |       |  Next.js / React / TS     |
|  (audit_toolkit/checks)   | ----> |  Posture Dashboard        |
+---------------------------+       +---------------------------+
       |             |                            ^
       v             v                            |
+------------+ +-------------+      +---------------------------+
| SQLite DB  | | Reporters   |      | Local REST API            |
| (History)  | | JSON/HTML/  | ---> | (endpoint-audit serve)    |
+------------+ | MD/JIRA/SH  |      +---------------------------+
               +-------------+
```

---

## Quick Start

### 1. Run an Endpoint Security Scan (Python CLI)

Zero external Python dependencies required (Python 3.10+).

```bash
# Run a scan and print a Markdown report
python3 -m audit_toolkit.cli scan

# Export JSON report (for the Next.js dashboard or SIEM ingestion)
python3 -m audit_toolkit.cli scan --format json --out report.json

# Export a self-contained HTML executive report
python3 -m audit_toolkit.cli scan --format html --out report.html

# Generate a review-first hardening shell script
python3 -m audit_toolkit.cli scan --format remediate --out harden.sh

# Generate JIRA REST API v3 issue payloads for CRITICAL/HIGH findings
python3 -m audit_toolkit.cli jira-export --project SEC --out jira_issues.json

# View scan history stored in SQLite
python3 -m audit_toolkit.cli history
```

### 2. Launch the Interactive Web Dashboard (Next.js / TypeScript)

```bash
# Terminal 1: Start the local Python REST API
python3 -m audit_toolkit.cli serve --port 8000

# Terminal 2: Start the Next.js dashboard
cd dashboard
npm install
npm run dev
```

You can also upload any `report.json` directly in the dashboard UI, or deploy `dashboard/` to **Vercel** as a static export (`npm run build`).

### 3. Run with Docker

```bash
docker compose up --build
```

### 4. Automated Linux Hardening (Ansible)

```bash
ansible-playbook -i inventory.ini ansible/harden_endpoint.yml --check
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
