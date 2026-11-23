import React from "react";
import { Finding } from "@/types/audit";

interface Props {
  finding: Finding;
}

export function FindingCard({ finding }: Props) {
  return (
    <article className="finding">
      <div className="finding-head">
        <div>
          <span className={`badge ${finding.severity}`}>{finding.severity}</span>{" "}
          <strong style={{ marginLeft: 6 }}>
            {finding.check_id}: {finding.title}
          </strong>
        </div>
        <div style={{ fontSize: 12, color: "#94a3b8" }}>
          {finding.category} &bull; {finding.cis_control} &bull; NIST{" "}
          {finding.nist_ref}
        </div>
      </div>
      <p style={{ margin: "6px 0", fontSize: 14 }}>{finding.description}</p>
      <div style={{ fontSize: 13, color: "#94a3b8" }}>
        <strong>Evidence:</strong> <code>{finding.evidence}</code>
      </div>
      <div style={{ fontSize: 13, marginTop: 6 }}>
        <strong>Remediation:</strong> {finding.remediation}
      </div>
      {finding.remediation_cmd && (
        <code className="code">{finding.remediation_cmd}</code>
      )}
    </article>
  );
}
