export interface EvidenceRecord {
  id: string;
  audit_id: string;
  scan_job_id?: string | null;
  finding_id?: string | null;
  evidence_type: string;
  file_path?: string | null;
  summary?: string | null;
  sha256_hash?: string | null;
  created_at?: string;
}
