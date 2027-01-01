import { api } from '../../../shared/services/api-client';

export const authorizationApi = {
  list: () => api<{ authorizations: any[] }>('/authorizations'),
  verifyDns: (id: string) => api(`/authorizations/${id}/verify-dns`, { method: 'POST' }),
  decide: (id: string, decision: 'approved' | 'revoked') =>
    api(`/authorizations/${id}/decision`, { method: 'POST', body: JSON.stringify({ decision }) }),
};
