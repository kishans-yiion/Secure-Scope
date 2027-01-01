import { api } from '../../../shared/services/api-client';

export const analyticsApi = {
  get: () => api<any>('/analytics'),
};
