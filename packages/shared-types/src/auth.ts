import type { CompanyRecord } from './company.js';
import type { UserProfile } from './user.js';

export interface AuthUser {
  id: string;
  email: string;
  fullName: string;
  isPlatformAdmin: boolean;
}

export interface AuthSession {
  user: AuthUser;
  profile?: UserProfile;
  companies: CompanyRecord[];
  activeCompanyId: string | null;
  activeRole: string | null;
  csrfToken: string;
}
