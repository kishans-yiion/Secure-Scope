export type AuditStatus = 'planned' | 'running' | 'review_required' | 'completed' | 'failed' | 'blocked';

export interface AuditRecord {
  id: string;
  company_id: string;
  website_id: string;
  title: string;
  audit_phase?: number;
  parent_audit_id?: string | null;
  risk_score?: number;
  risk_category?: string;
  coverage_percent?: number;
  status: AuditStatus | string;
  overall_rating?: string | null;
  overall_review_notes?: string | null;
  created_at?: string;
  updated_at?: string;
}
