import { BaseRepository } from '../../db/repositories/base.repository.js';

export class ScanJobsRepository extends BaseRepository {
  getToolExecutions(jobId: string, companyId: string) {
    const executions = this.db
      .prepare(
        `SELECT * FROM tool_executions
         WHERE scan_job_id = ? AND company_id = ?
         ORDER BY execution_order ASC, created_at ASC`
      )
      .all(jobId, companyId) as Array<Record<string, unknown>>;

    const getAttempts = this.db.prepare(
      `SELECT * FROM tool_execution_attempts
       WHERE tool_execution_id = ?
       ORDER BY attempt_number ASC`
    );

    return executions.map((exec) => ({
      ...exec,
      attempts: getAttempts.all(exec.id as string),
    }));
  }

  getToolCatalog() {
    return this.db.prepare('SELECT * FROM tool_catalog ORDER BY name ASC').all();
  }
}
