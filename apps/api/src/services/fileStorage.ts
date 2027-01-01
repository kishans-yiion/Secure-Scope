import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const STORAGE_ROOT = path.resolve(process.cwd(), '..', '..', 'storage');
const EVIDENCE_DIR = path.join(STORAGE_ROOT, 'evidence');
const REPORTS_DIR = path.join(STORAGE_ROOT, 'reports');

function ensureDir(dir: string) {
  fs.mkdirSync(dir, { recursive: true });
}

function safeSegment(seg: string): string {
  return path.basename(seg).replace(/[^a-zA-Z0-9._-]/g, '_') || 'default';
}

function safeJoin(baseDir: string, ...segments: string[]): string {
  const clean = segments.map(safeSegment);
  const resolved = path.resolve(baseDir, ...clean);
  if (!resolved.startsWith(baseDir + path.sep) && resolved !== baseDir) {
    throw new Error('Path traversal rejected in protected storage.');
  }
  return resolved;
}

export function writeProtectedEvidence(
  auditId: string,
  category: 'dns' | 'http' | 'tls' | 'scanner-outputs',
  fileName: string,
  content: string
): { path: string; sha256: string } {
  const targetDir = safeJoin(EVIDENCE_DIR, auditId, category);
  ensureDir(targetDir);
  const target = safeJoin(targetDir, fileName);
  fs.writeFileSync(target, content, 'utf8');
  const sha256 = crypto.createHash('sha256').update(content).digest('hex');
  return { path: target, sha256 };
}

export function writeProtectedReportBundle(
  companyId: string,
  auditId: string,
  reportId: string,
  payload: unknown,
  pdfBuffer: Buffer,
  sha256Hash: string
): { jsonPath: string; pdfPath: string; integrityPath: string } {
  const targetDir = safeJoin(REPORTS_DIR, companyId, auditId);
  ensureDir(targetDir);
  const jsonPath = safeJoin(targetDir, `${reportId}.report.json`);
  const pdfPath = safeJoin(targetDir, `${reportId}.report.pdf`);
  const integrityPath = safeJoin(targetDir, `${reportId}.integrity.json`);

  fs.writeFileSync(jsonPath, JSON.stringify(payload, null, 2), 'utf8');
  fs.writeFileSync(pdfPath, pdfBuffer);
  fs.writeFileSync(
    integrityPath,
    JSON.stringify(
      {
        reportId,
        companyId,
        auditId,
        sha256Hash,
        pdfSha256: crypto.createHash('sha256').update(pdfBuffer).digest('hex'),
        generatedAt: new Date().toISOString(),
      },
      null,
      2
    ),
    'utf8'
  );
  return { jsonPath, pdfPath, integrityPath };
}
