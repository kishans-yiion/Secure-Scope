import { ScanJobsRepository } from './scan-jobs.repository.js';

export enum ToolStatus {
  PENDING = 'pending',
  QUEUED = 'queued',
  RUNNING = 'running',
  COMPLETED = 'completed',
  COMPLETED_WITH_FINDINGS = 'completed_with_findings',
  COMPLETED_NO_FINDINGS = 'completed_no_findings',
  FAILED = 'failed',
  TIMED_OUT = 'timed_out',
  SKIPPED = 'skipped',
  APPROVAL_REQUIRED = 'approval_required',
  BLOCKED = 'blocked',
  CANCELLED = 'cancelled',
  NOT_INSTALLED = 'not_installed',
  UNSUPPORTED = 'unsupported',
  PARSE_FAILED = 'parse_failed',
}

export function mapExitCodeToStatus(exitCode: number, findingsCount = 0): ToolStatus {
  if (exitCode === 0) {
    return findingsCount > 0 ? ToolStatus.COMPLETED_WITH_FINDINGS : ToolStatus.COMPLETED_NO_FINDINGS;
  }
  if (exitCode === 124 || exitCode === 137) {
    return ToolStatus.TIMED_OUT;
  }
  return ToolStatus.FAILED;
}

export class ScanJobsService {
  constructor(private readonly repo = new ScanJobsRepository()) {}

  listJobTools(jobId: string, companyId: string) {
    return this.repo.getToolExecutions(jobId, companyId);
  }

  listToolCatalog() {
    return this.repo.getToolCatalog();
  }
}
