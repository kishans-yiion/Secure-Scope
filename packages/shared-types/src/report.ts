export interface ReportRecord {
  id: string;
  audit_id: string;
  company_id: string;
  title: string;
  sha256_hash: string;
  file_path?: string | null;
  created_at?: string;
}

export interface ReportVerificationResult {
  verified: boolean;
  status: 'VERIFIED_INTACT' | 'HASH_MISMATCH_OR_UNKNOWN';
  reportId?: string;
  title?: string;
  issuedAt?: string;
}
