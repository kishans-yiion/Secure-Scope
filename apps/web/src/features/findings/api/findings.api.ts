import { api } from '../../../shared/services/api-client';

export const findingsApi = {
  list: (auditId?: string) => api<{ findings: any[] }>(auditId ? `/findings?auditId=${auditId}` : '/findings'),
  get: (findingId: string) => api<any>(`/findings/${findingId}`),
  update: (findingId: string, payload: Record<string, unknown>) =>
    api(`/findings/${findingId}`, { method: 'PATCH', body: JSON.stringify(payload) }),
};
