export interface ActivityLogRecord {
  id: string;
  company_id: string;
  actor_user_id?: string | null;
  action: string;
  entity_type?: string | null;
  entity_id?: string | null;
  details_json?: string | null;
  created_at?: string;
}
