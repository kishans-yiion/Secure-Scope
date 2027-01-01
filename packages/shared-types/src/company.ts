export interface CompanyRecord {
  id: string;
  name: string;
  slug: string;
  role: string;
}

export interface CompanyMember {
  id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: string;
  status: string;
  created_at?: string;
}
