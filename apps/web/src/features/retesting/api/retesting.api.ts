import { api } from '../../../shared/services/api-client';

export const retestingApi = {
  retestAudit: (auditId: string) => api(`/audits/${auditId}/retest`, { method: 'POST' }),
  retryTool: (jobId: string, tool: string) =>
    api(`/scan-jobs/${jobId}/retry-tool`, { method: 'POST', body: JSON.stringify({ tool }) }),
};
