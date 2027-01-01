export type ScanProfile = 'basic' | 'standard' | 'advanced';

export interface ScanJobRecord {
  id: string;
  audit_id: string;
  website_id: string;
  target_url: string;
  profile: ScanProfile;
  status: string;
  info_json?: string | null;
  tools_json?: string | null;
  logs_text?: string | null;
  blocked_reason?: string | null;
}
