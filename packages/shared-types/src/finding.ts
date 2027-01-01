export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingStatus = 'open' | 'in-progress' | 'fixed-pending-verification' | 'closed-verified';

export interface FindingRecord {
  id: string;
  finding_code?: string;
  posture_rank?: number;
  title: string;
  severity: Severity;
  cvss_score?: number | null;
  cvss_vector?: string | null;
  category?: string;
  cwe_id?: string | null;
  status: FindingStatus;
  affected_url: string;
  description?: string | null;
  root_cause?: string | null;
  potential_impact?: string | null;
  remediation_guidance: string;
  retest_result?: string | null;
}
