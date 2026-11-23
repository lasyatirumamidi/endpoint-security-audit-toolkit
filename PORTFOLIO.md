# Endpoint Security Audit & Hardening Toolkit — Portfolio & Resume Pack

**Author:** Lasya Tirumamidi — B.S. Information Sciences & Technology (Cybersecurity Analytics & Operations), Penn State | CompTIA Security+ (SY0-701)

---

## 1. Resume-Ready Project Description

**Endpoint Security Audit & Hardening Toolkit** *(Python, Next.js, TypeScript, SQLite, Docker, Ansible, REST APIs, CI/CD)*
- Developed a cross-platform Python endpoint security audit engine (`macOS`, `Linux`, `Windows`) to assess **patching & updates**, **host firewall configuration**, **full-disk encryption** (FileVault/LUKS/BitLocker), **administrative privileges**, and **authentication / TCP/IP port exposure**.
- Automated risk classification (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`PASS`), 0–100 security posture scoring mapped to **CIS Controls** and **NIST SP 800-53**, and multi-format reporting (**JSON**, **Markdown**, **HTML**, and review-first remediation scripts).
- Built a **Next.js / React / TypeScript** security posture dashboard backed by a **Python REST API** and **SQLite** scan history database, with **JIRA REST API v3** ticket payload generation for high-severity findings.
- Containerized the audit API with **Docker**, authored an **Ansible** endpoint hardening playbook, and configured **GitHub Actions CI/CD** running automated unit/CLI tests and TypeScript/Next.js builds.

---

## 2. Skills Mapping (Resume → Project Files)

| Resume Skill | How It Is Implemented | File(s) |
|---|---|---|
| **Python** | Modular cross-platform audit engine, risk scoring, CLI, REST API | `audit_toolkit/` |
| **Endpoint Management / macOS / Linux / Windows** | OS-specific checks for patching, firewall, encryption, admins, auth | `audit_toolkit/checks/` |
| **TCP/IP & Networking** | Active listener inspection (`lsof`/`ss`/`netstat`) for risky ports (`21`, `23`, `445`, `3389`) | `audit_toolkit/checks/authentication.py` |
| **SQL** | SQLite schema, indexed scan history, and posture tracking | `audit_toolkit/storage.py` |
| **JIRA & REST APIs** | JIRA REST API v3 issue payload builder & HTTP client + local REST API server | `audit_toolkit/integrations.py`, `audit_toolkit/cli.py` |
| **React / Next.js / TypeScript / HTML & CSS / UI/UX** | Interactive dark-mode security posture dashboard with severity/category filters & JSON upload | `dashboard/src/app/page.tsx`, `dashboard/src/app/globals.css` |
| **Docker** | Containerized audit API service and persistent volume | `Dockerfile`, `docker-compose.yml` |
| **Ansible (IaC)** | Automated Linux UFW firewall & SSH hardening playbook | `ansible/harden_endpoint.yml` |
| **CI/CD & Git/GitHub** | GitHub Actions workflow running `unittest` and `next build` | `.github/workflows/ci.yml` |
| **QA Testing & Debugging** | 10 unit & end-to-end CLI tests with OS command mocking | `tests/` |

---

## 3. Project File Structure

```text
endpoint-security-audit-toolkit/
├── README.md
├── PORTFOLIO.md
├── pyproject.toml
├── Dockerfile
├── docker-compose.yml
├── .gitignore
├── .github/workflows/ci.yml
├── ansible/harden_endpoint.yml
├── audit_toolkit/
│   ├── __init__.py
│   ├── models.py
│   ├── runner.py
│   ├── scoring.py
│   ├── storage.py
│   ├── integrations.py
│   ├── reporters.py
│   ├── cli.py
│   └── checks/
│       ├── __init__.py
│       ├── patching.py
│       ├── firewall.py
│       ├── encryption.py
│       ├── privileges.py
│       └── authentication.py
├── dashboard/
│   ├── package.json
│   ├── tsconfig.json
│   ├── next.config.mjs
│   └── src/app/
│       ├── layout.tsx
│       ├── globals.css
│       └── page.tsx
└── tests/
    ├── test_checks.py
    ├── test_scoring_and_reports.py
    └── test_cli.py
```

---

## 4. Commands to Demo & Run

### Run Python Tests
```bash
python3 -m unittest discover -s tests -v
```

### Run Security Audit CLI
```bash
# Markdown report (no DB write)
python3 -m audit_toolkit.cli scan --no-save --format markdown

# JSON report for dashboard
python3 -m audit_toolkit.cli scan --format json --out report.json

# Self-contained HTML executive report
python3 -m audit_toolkit.cli scan --format html --out report.html

# Review-first hardening script
python3 -m audit_toolkit.cli scan --format remediate --out harden.sh

# JIRA REST API v3 payloads for CRITICAL/HIGH findings
python3 -m audit_toolkit.cli jira-export --project SEC --out jira_issues.json

# View SQLite scan history
python3 -m audit_toolkit.cli history
```

### Launch Local API + Next.js Dashboard
```bash
# Terminal 1: Start Python REST API
python3 -m audit_toolkit.cli serve --port 8000

# Terminal 2: Start Next.js dashboard
cd dashboard
npm run dev
```

### Docker
```bash
docker compose up --build
```

---

## 5. Interview Talking Points (Cyber & IT Internships)

- **Why zero external Python dependencies for the core CLI?**  
  In real IT/incident-response environments, you want an endpoint audit tool that runs immediately on any host with standard Python 3.10+ without needing `pip install` or internet access.
- **How do you prevent automated remediation from breaking a machine?**  
  Instead of blindly mutating system settings during a scan, the toolkit generates a **review-first remediation script** (`--format remediate`) and an idempotent **Ansible playbook** (`ansible/harden_endpoint.yml`) with `--check` mode support.
- **How does it connect security findings to IT operations?**  
  High and Critical findings map to **CIS Controls** and **NIST SP 800-53**, are stored in **SQLite** to track posture over time, and can be exported directly as **JIRA REST API v3** tickets for IT/SecOps triage.
