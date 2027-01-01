export interface NotificationRecord {
  id: string;
  company_id: string;
  user_id?: string | null;
  title: string;
  message: string;
  severity?: string;
  is_read: number;
  created_at?: string;
}
