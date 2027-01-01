export type Tab = 'overview' | 'websites' | 'analytics' | 'findings' | 'reports' | 'governance' | 'profile' | 'logs';

export interface Company {
  id: string;
  name: string;
  slug: string;
  role: string;
}

export interface AuthSession {
  user: { id: string; email: string; fullName: string; isPlatformAdmin: boolean };
  profile?: { id: string; email: string; full_name: string; job_title: string; mfa_enabled: number; email_verified: number };
  companies: Company[];
  activeCompanyId: string | null;
  activeRole: string | null;
  csrfToken: string;
}
