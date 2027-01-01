import { canonicalizeUrl } from './targetValidation.js';

export function validateRedirectTarget(locationUrl: string, allowedHosts: string[], allowHttp = false): { ok: boolean; reason?: string } {
  const canon = canonicalizeUrl(locationUrl, allowHttp);
  if (!canon.ok) return { ok: false, reason: canon.reason };
  const inScope = allowedHosts.some((h) => canon.canonicalHost === h || canon.canonicalHost.endsWith(`.${h}`));
  if (!inScope) return { ok: false, reason: `Redirect host ${canon.canonicalHost} is out of scope.` };
  return { ok: true };
}
