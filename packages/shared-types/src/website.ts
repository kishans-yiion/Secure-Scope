export interface WebsiteRecord {
  id: string;
  name: string;
  base_url: string;
  canonical_host: string;
  environment?: string;
  criticality?: string;
  scope_policy?: string;
  last_info_json?: string | null;
  archived?: number;
  created_at?: string;
}
