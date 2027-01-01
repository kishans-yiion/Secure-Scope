import { api } from '../../../shared/services/api-client';
import type { AuthSession } from '../../../shared/types';

export const authApi = {
  me: () => api<AuthSession>('/auth/me'),
  login: (email: string, password: string) =>
    api<AuthSession>('/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) }),
  logout: () => api('/auth/logout', { method: 'POST' }),
};
