import React from "react";
import { Finding } from "@/types/audit";

interface Props {
  findings: Finding[];
}

export function CompliancePanel({ findings }: Props) {
  const total = findings.length;
  const passed = findings.filter((f) => f.status === "PASS").length;
  const pct = total > 0 ? Math.round((passed / total) * 100) : 100;

  return (
    <section className="card" style={{ marginBottom: 20 }}>
      <div className="finding-head" style={{ marginBottom: 4 }}>
        <div className="card-label">CIS &amp; NIST SP 800-53 Compliance</div>
        <strong style={{ color: "#38bdf8" }}>{pct}% Passing</strong>
      </div>
      <div style={{ fontSize: 13, color: "#94a3b8" }}>
        {passed} of {total} controls passing across Patching, Firewall,
        Encryption, Privileges, and Authentication/Network.
      </div>
    </section>
  );
}
