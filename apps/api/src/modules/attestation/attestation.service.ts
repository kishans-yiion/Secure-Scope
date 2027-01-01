import crypto from 'node:crypto';
import { ReportsRepository } from '../reports/reports.repository.js';

export class AttestationService {
  constructor(private readonly reportsRepo = new ReportsRepository()) {}

  verifyIntegrity(companyId: string, opts: { sha256Hash?: string; rawContent?: string }) {
    const suppliedHash = (opts.sha256Hash || '').trim().toLowerCase();
    const computedHash = opts.rawContent
      ? crypto.createHash('sha256').update(opts.rawContent).digest('hex')
      : suppliedHash;

    if (!computedHash) {
      return { ok: false as const, error: 'Provide a SHA-256 hash or report JSON content.' };
    }

    const match = this.reportsRepo.findBySha256(companyId, computedHash);
    return {
      ok: true as const,
      verified: Boolean(match),
      computedHash,
      status: match ? 'VERIFIED_INTACT' : 'UNVERIFIED_OR_MODIFIED',
      matchedReport: match ?? null,
    };
  }
}
