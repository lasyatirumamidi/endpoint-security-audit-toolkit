"use client";

import React, { useMemo, useState } from "react";
import { CompliancePanel } from "@/components/CompliancePanel";
import { FilterBar } from "@/components/FilterBar";
import { FindingCard } from "@/components/FindingCard";
import { SummaryCards } from "@/components/SummaryCards";
import { AuditReport } from "@/types/audit";

const SAMPLE_REPORT: AuditReport = {
  scan_id: "demo-9a2f",
  hostname: "psu-endpoint-01",
  os_name: "macos",
  os_version: "15.1",
  timestamp: "2026-11-22T23:30:00Z",
  score: 69,
  risk_rating: "HIGH",
  summary: {
    total_checks: 7,
    CRITICAL: 0,
    HIGH: 2,
    MEDIUM: 1,
    LOW: 1,
    PASS: 3,
    INFO: 0
  },
  findings: [
    {
      check_id: "ENC-001",
      title: "FileVault Full-Disk Encryption Enabled",
      category: "Disk Encryption",
      severity: "PASS",
      status: "PASS",
      description: "macOS FileVault is encrypting the startup volume at rest.",
      evidence: "FileVault is On.",
      remediation: "No action required.",
      cis_control: "CIS 3.6",
      nist_ref: "SC-28"
    },
    {
      check_id: "FW-001",
      title: "macOS Application Firewall Disabled",
      category: "Firewall Configuration",
      severity: "HIGH",
      status: "FAIL",
      description:
        "Host application firewall is disabled, exposing local services to network traffic.",
      evidence: "Firewall is disabled. (State = 0)",
      remediation: "Enable the macOS Application Firewall.",
      remediation_cmd:
        "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on",
      cis_control: "CIS 4.4",
      nist_ref: "SC-7"
    },
    {
      check_id: "PATCH-002",
      title: "Critical Security Updates Auto-Install Disabled",
      category: "Patching & Updates",
      severity: "HIGH",
      status: "FAIL",
      description:
        "Critical security patches (XProtect/MRT/Gatekeeper) are not set to auto-install.",
      evidence: "CriticalUpdateInstall = 0",
      remediation:
        "Enable automatic installation of system data files and security updates.",
      remediation_cmd:
        "sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool true",
      cis_control: "CIS 7.3",
      nist_ref: "SI-2"
    },
    {
      check_id: "AUTH-001",
      title: "Screen Lock Password Requirement Not Enforced",
      category: "Authentication & Network",
      severity: "MEDIUM",
      status: "FAIL",
      description:
        "Unattended endpoint may remain unlocked without immediate password prompt.",
      evidence: "askForPassword != 1",
      remediation:
        "Require password immediately after sleep or screen saver begins.",
      remediation_cmd:
        "defaults write com.apple.screensaver askForPassword -int 1",
      cis_control: "CIS 4.3",
      nist_ref: "AC-11"
    },
    {
      check_id: "FW-002",
      title: "macOS Firewall Stealth Mode Disabled",
      category: "Firewall Configuration",
      severity: "LOW",
      status: "FAIL",
      description:
        "Endpoint responds to unauthenticated network probes (ICMP/SYN).",
      evidence: "Stealth mode disabled",
      remediation:
        "Enable firewall stealth mode to reduce network discoverability.",
      remediation_cmd:
        "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on",
      cis_control: "CIS 4.4",
      nist_ref: "SC-7"
    },
    {
      check_id: "PRIV-001",
      title: "Admin Group Membership Within Threshold",
      category: "Administrative Privileges",
      severity: "PASS",
      status: "PASS",
      description: "Local administrator group has a minimal number of accounts.",
      evidence: "Admins (1): lasya",
      remediation: "No action required.",
      cis_control: "CIS 5.4",
      nist_ref: "AC-6"
    },
    {
      check_id: "NET-001",
      title: "No High-Risk Listening TCP/IP Ports Detected",
      category: "Authentication & Network",
      severity: "PASS",
      status: "PASS",
      description:
        "Common high-risk services (FTP, Telnet, SMB, RDP) are not listening.",
      evidence: "Scanned active TCP listeners",
      remediation: "No action required.",
      cis_control: "CIS 4.8",
      nist_ref: "CM-7"
    }
  ]
};

export default function DashboardPage() {
  const [report, setReport] = useState<AuditReport>(SAMPLE_REPORT);
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [categoryFilter, setCategoryFilter] = useState<string>("ALL");
  const [search, setSearch] = useState<string>("");
  const [apiStatus, setApiStatus] = useState<string>("");

  const categories = useMemo(() => {
    const set = new Set(report.findings.map((f) => f.category));
    return ["ALL", ...Array.from(set)];
  }, [report]);

  const filteredFindings = useMemo(() => {
    return report.findings.filter((f) => {
      if (severityFilter !== "ALL" && f.severity !== severityFilter) return false;
      if (categoryFilter !== "ALL" && f.category !== categoryFilter) return false;
      if (
        search &&
        !`${f.check_id} ${f.title} ${f.description} ${f.remediation}`
          .toLowerCase()
          .includes(search.toLowerCase())
      ) {
        return false;
      }
      return true;
    });
  }, [report, severityFilter, categoryFilter, search]);

  async function runLiveScan() {
    setApiStatus("Connecting to local Python API (127.0.0.1:8000)...");
    try {
      const res = await fetch("http://127.0.0.1:8000/api/scans/run", {
        method: "POST"
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data: AuditReport = await res.json();
      setReport(data);
      setApiStatus(`Live scan ${data.scan_id} completed.`);
    } catch {
      setApiStatus(
        "Local API not running. Start it with `endpoint-audit serve` or upload a JSON report."
      );
    }
  }

  function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result)) as AuditReport;
        setReport(parsed);
        setApiStatus(`Loaded report ${parsed.scan_id} from ${file.name}.`);
      } catch {
        setApiStatus("Invalid JSON audit report file.");
      }
    };
    reader.readAsText(file);
  }

  return (
    <main className="container">
      <header className="topbar">
        <div>
          <h1 className="title">Endpoint Security Audit &amp; Hardening</h1>
          <div className="subtitle">
            Host: <strong>{report.hostname}</strong> &bull; OS: {report.os_name}{" "}
            {report.os_version} &bull; Scan ID: <code>{report.scan_id}</code>
          </div>
        </div>
        <div className="actions">
          <button className="btn btn-primary" onClick={runLiveScan}>
            Run Live API Scan
          </button>
          <label className="btn">
            Upload JSON Report
            <input
              type="file"
              accept=".json"
              onChange={handleFileUpload}
              style={{ display: "none" }}
            />
          </label>
        </div>
      </header>

      {apiStatus && (
        <div className="card" style={{ marginBottom: 18, fontSize: 13 }}>
          {apiStatus}
        </div>
      )}

      <SummaryCards report={report} />
      <CompliancePanel findings={report.findings} />

      <FilterBar
        severityFilter={severityFilter}
        onSeverityChange={setSeverityFilter}
        categoryFilter={categoryFilter}
        onCategoryChange={setCategoryFilter}
        categories={categories}
        search={search}
        onSearchChange={setSearch}
      />

      <section className="finding-list">
        {filteredFindings.map((f) => (
          <FindingCard key={f.check_id} finding={f} />
        ))}
      </section>
    </main>
  );
}
