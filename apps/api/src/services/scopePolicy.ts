import dns from 'node:dns/promises';
import net from 'node:net';

export interface ScopeConfig {
  allowedHosts: string[];
  allowedPaths: string[];
  excludedPaths: string[];
  allowedProfiles: string[];
  allowHttp: boolean;
}

export interface AuthorizationRecord {
  id: string;
  status: string;
  valid_from: string;
  valid_until: string;
}

export interface ValidationResult {
  valid: boolean;
  canonicalUrl?: string;
  canonicalHost?: string;
  resolvedIps?: string[];
  reason?: string;
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function isBlockedIpv4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  const ranges: Array<[number, number]> = [
    [ipv4ToInt('0.0.0.0'), ipv4ToInt('0.255.255.255')],
    [ipv4ToInt('10.0.0.0'), ipv4ToInt('10.255.255.255')],
    [ipv4ToInt('100.64.0.0'), ipv4ToInt('100.127.255.255')],
    [ipv4ToInt('127.0.0.0'), ipv4ToInt('127.255.255.255')],
    [ipv4ToInt('169.254.0.0'), ipv4ToInt('169.254.255.255')],
    [ipv4ToInt('172.16.0.0'), ipv4ToInt('172.31.255.255')],
    [ipv4ToInt('192.0.0.0'), ipv4ToInt('192.0.0.255')],
    [ipv4ToInt('192.0.2.0'), ipv4ToInt('192.0.2.255')],
    [ipv4ToInt('192.168.0.0'), ipv4ToInt('192.168.255.255')],
    [ipv4ToInt('198.18.0.0'), ipv4ToInt('198.19.255.255')],
    [ipv4ToInt('198.51.100.0'), ipv4ToInt('198.51.100.255')],
    [ipv4ToInt('203.0.113.0'), ipv4ToInt('203.0.113.255')],
    [ipv4ToInt('224.0.0.0'), ipv4ToInt('255.255.255.255')],
  ];
  return ranges.some(([start, end]) => n >= start && n <= end);
}

function isBlockedIpv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::') return true;
  if (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) return true;
  if (lower.startsWith('ff')) return true;
  if (lower.startsWith('::ffff:')) {
    const v4 = lower.replace('::ffff:', '');
    if (net.isIPv4(v4)) return isBlockedIpv4(v4);
  }
  return false;
}

export function isBlockedIp(ip: string): boolean {
  if (net.isIPv4(ip)) return isBlockedIpv4(ip);
  if (net.isIPv6(ip)) return isBlockedIpv6(ip);
  return true;
}

export function canonicalizeUrl(
  rawUrl: string,
  allowHttp = false
): { ok: true; url: URL; canonicalHost: string } | { ok: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, reason: 'Malformed URL.' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'Credentials embedded in URLs are prohibited.' };
  }

  const allowedSchemes = allowHttp ? ['https:', 'http:'] : ['https:'];
  if (!allowedSchemes.includes(parsed.protocol)) {
    return { ok: false, reason: `Unsupported URL scheme "${parsed.protocol}". Only ${allowedSchemes.join(', ')} allowed.` };
  }

  if (parsed.port && !['80', '443', '8080', '8443'].includes(parsed.port)) {
    return { ok: false, reason: `Port "${parsed.port}" is not in the permitted web port list.` };
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!host || host === 'localhost') {
    return { ok: false, reason: 'Hostname is empty or refers to localhost.' };
  }

  if (net.isIP(host) && isBlockedIp(host)) {
    return { ok: false, reason: 'Direct IP refers to a blocked loopback, private, link-local, or reserved range.' };
  }

  return { ok: true, url: parsed, canonicalHost: host };
}

export async function validateTargetAndScope(
  rawUrl: string,
  auth: AuthorizationRecord,
  scope: ScopeConfig,
  profile: string
): Promise<ValidationResult> {
  if (auth.status !== 'approved') {
    return {
      valid: false,
      reason: `Authorization status is "${auth.status}". Must be "approved" before any scan traffic is sent.`,
    };
  }

  const now = Date.now();
  const validFrom = Date.parse(auth.valid_from);
  const validUntil = Date.parse(auth.valid_until);
  if (Number.isNaN(validFrom) || Number.isNaN(validUntil) || now < validFrom || now > validUntil) {
    return { valid: false, reason: 'Authorization is outside its valid time window or expired.' };
  }

  if (scope.allowedProfiles.length && !scope.allowedProfiles.includes(profile)) {
    return { valid: false, reason: `Scan profile "${profile}" is not permitted by the approved scope.` };
  }

  const canon = canonicalizeUrl(rawUrl, scope.allowHttp);
  if (!canon.ok) {
    return { valid: false, reason: canon.reason };
  }

  const hostAllowed = scope.allowedHosts.some((pattern) => {
    const p = pattern.toLowerCase().trim();
    if (p.startsWith('*.')) {
      const suffix = p.slice(1);
      return canon.canonicalHost.endsWith(suffix) && canon.canonicalHost.length > suffix.length;
    }
    return canon.canonicalHost === p;
  });

  if (!hostAllowed) {
    return { valid: false, reason: `Host "${canon.canonicalHost}" is not in the approved scope allowlist.` };
  }

  const pathname = canon.url.pathname || '/';
  const isExcluded = scope.excludedPaths.some((ex) => ex && pathname.startsWith(ex));
  if (isExcluded) {
    return { valid: false, reason: `Path "${pathname}" matches an explicit scope exclusion.` };
  }

  const isPathAllowed = scope.allowedPaths.length === 0 || scope.allowedPaths.some((ap) => pathname.startsWith(ap));
  if (!isPathAllowed) {
    return { valid: false, reason: `Path "${pathname}" is outside allowed scope paths.` };
  }

  let resolvedIps: string[] = [];
  if (net.isIP(canon.canonicalHost)) {
    if (isBlockedIp(canon.canonicalHost)) {
      return { valid: false, reason: 'Target IP is in a blocked range.' };
    }
    resolvedIps = [canon.canonicalHost];
  } else {
    try {
      const records = await dns.lookup(canon.canonicalHost, { all: true });
      if (!records.length) {
        return { valid: false, reason: `DNS resolution returned no addresses for "${canon.canonicalHost}".` };
      }
      for (const rec of records) {
        if (isBlockedIp(rec.address)) {
          return {
            valid: false,
            reason: `DNS resolved "${canon.canonicalHost}" to blocked address "${rec.address}".`,
          };
        }
        resolvedIps.push(rec.address);
      }
    } catch {
      return { valid: false, reason: `DNS resolution failed for "${canon.canonicalHost}".` };
    }
  }

  return {
    valid: true,
    canonicalUrl: canon.url.toString(),
    canonicalHost: canon.canonicalHost,
    resolvedIps,
  };
}
