import { api } from '../../../shared/services/api-client';

export const reportsApi = {
  list: () => api<{ reports: any[] }>('/reports'),
  generate: (auditId: string) => api(`/audits/${auditId}/reports`, { method: 'POST' }),
  verify: (payload: { sha256Hash?: string; rawContent?: string }) =>
    api<any>('/reports/verify', { method: 'POST', body: JSON.stringify(payload) }),
};
