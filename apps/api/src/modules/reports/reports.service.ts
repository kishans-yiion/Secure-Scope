import crypto from 'node:crypto';
import { ReportsRepository } from './reports.repository.js';
import { buildReportPdfBuffer } from './pdfBuilder.js';

export class ReportsService {
  constructor(private readonly repo = new ReportsRepository()) {}

  listReports(companyId: string) {
    return this.repo.listByCompany(companyId);
  }

  getReport(reportId: string, companyId: string) {
    return this.repo.getById(reportId, companyId);
  }

  generatePdf(reportId: string, companyId: string): { pdfBuffer: Buffer; pdfSha256: string; reportSha256: string; auditId: string; report: any } | null {
    const row = this.repo.getById(reportId, companyId);
    if (!row) return null;
    const report = JSON.parse(row.report_json);
    const pdfBuffer = buildReportPdfBuffer(report, row.sha256_hash);
    const pdfSha256 = crypto.createHash('sha256').update(pdfBuffer).digest('hex');
    return {
      pdfBuffer,
      pdfSha256,
      reportSha256: row.sha256_hash,
      auditId: row.audit_id,
      report,
    };
  }
}
