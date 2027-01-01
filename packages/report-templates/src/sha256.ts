import crypto from 'node:crypto';

export function computeSha256(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function verifySha256(data: Buffer | string, expectedHash: string): boolean {
  return computeSha256(data) === expectedHash.trim().toLowerCase();
}
