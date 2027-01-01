export type AuthorizationStatus = 'pending' | 'approved' | 'rejected' | 'expired';

export interface AuthorizationRecord {
  id: string;
  website_id: string;
  company_id: string;
  authorized_by_name: string;
  authorized_by_role: string;
  authorization_type: string;
  reference_code: string;
  allowed_scan_mode: 'passive' | 'active';
  status: AuthorizationStatus;
  dns_txt_token?: string | null;
  dns_verified?: number;
  expires_at?: string | null;
  created_at?: string;
}
