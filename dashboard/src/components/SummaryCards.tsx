import React from "react";
import { AuditReport } from "@/types/audit";

interface Props {
  report: AuditReport;
}

export function SummaryCards({ report }: Props) {
  return (
    <section className="grid">
      <div className="card">
        <div className="card-label">Posture Score</div>
        <div className="card-value" style={{ color: "#38bdf8" }}>
          {report.score}/100
        </div>
      </div>
      <div className="card">
        <div className="card-label">Overall Risk</div>
        <div className="card-value">{report.risk_rating}</div>
      </div>
      <div className="card">
        <div className="card-label">Critical / High</div>
        <div className="card-value" style={{ color: "#fca5a5" }}>
          {(report.summary.CRITICAL ?? 0) + (report.summary.HIGH ?? 0)}
        </div>
      </div>
      <div className="card">
        <div className="card-label">Medium / Low</div>
        <div className="card-value" style={{ color: "#fde68a" }}>
          {(report.summary.MEDIUM ?? 0) + (report.summary.LOW ?? 0)}
        </div>
      </div>
      <div className="card">
        <div className="card-label">Passing Checks</div>
        <div className="card-value" style={{ color: "#86efac" }}>
          {report.summary.PASS ?? 0}
        </div>
      </div>
    </section>
  );
}
