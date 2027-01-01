import { BaseRepository } from '../../db/repositories/base.repository.js';

export class ReportsRepository extends BaseRepository {
  listByCompany(companyId: string) {
    return this.db
      .prepare(
        `SELECT r.id, r.audit_id, r.title, r.version, r.attestation_text, r.sha256_hash, r.created_at,
                a.title as audit_title, u.full_name as generated_by_name
         FROM reports r
         JOIN audits a ON a.id = r.audit_id
         JOIN users u ON u.id = r.generated_by
         WHERE r.company_id = ?
         ORDER BY r.created_at DESC, r.version DESC`
      )
      .all(companyId);
  }

  getById(reportId: string, companyId: string) {
    return this.db
      .prepare('SELECT * FROM reports WHERE id = ? AND company_id = ?')
      .get(reportId, companyId) as { id: string; audit_id: string; report_json: string; sha256_hash: string; title: string; version: number } | undefined;
  }

  getNextVersion(auditId: string, companyId: string): number {
    const row = this.db
      .prepare('SELECT COALESCE(MAX(version), 0) as max_v FROM reports WHERE audit_id = ? AND company_id = ?')
      .get(auditId, companyId) as { max_v: number };
    return (row?.max_v ?? 0) + 1;
  }

  findBySha256(companyId: string, sha256Hash: string) {
    return this.db
      .prepare('SELECT id, title, version, created_at, sha256_hash FROM reports WHERE company_id = ? AND sha256_hash = ?')
      .get(companyId, sha256Hash);
  }
}
