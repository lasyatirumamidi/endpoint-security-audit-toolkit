export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "PASS" | "INFO";

export interface Finding {
  check_id: string;
  title: string;
  category: string;
  severity: Severity;
  status: string;
  description: string;
  evidence: string;
  remediation: string;
  remediation_cmd?: string;
  cis_control?: string;
  nist_ref?: string;
}

export interface AuditReport {
  scan_id: string;
  hostname: string;
  os_name: string;
  os_version: string;
  timestamp: string;
  score: number;
  risk_rating: string;
  summary: Record<string, number>;
  findings: Finding[];
}
