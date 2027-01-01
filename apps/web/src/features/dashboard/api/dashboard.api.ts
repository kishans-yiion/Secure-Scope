import { api } from '../../../shared/services/api-client';

export const dashboardApi = {
  getSummary: () => api<any>('/dashboard'),
  reset: () => api('/dashboard/reset', { method: 'POST' }),
};
