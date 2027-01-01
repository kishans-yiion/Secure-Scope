import { api } from '../../../shared/services/api-client';

export const websitesApi = {
  list: (includeArchived = false) => api<{ websites: any[] }>(`/websites?includeArchived=${includeArchived}`),
  create: (payload: { name: string; baseUrl: string; environment?: string; criticality?: string; allowHttp?: boolean }) =>
    api('/websites', { method: 'POST', body: JSON.stringify(payload) }),
  quickScan: (payload: { url: string; profile: string; authorizedConfirmed: boolean; includeWapitiFull?: boolean; enableNmap?: boolean; activeScanApproved?: boolean }) =>
    api('/quick-scan', { method: 'POST', body: JSON.stringify(payload) }),
};
