import dns from 'node:dns/promises';
import { isBlockedIp } from './ipValidator.js';

export async function revalidateHostnameDns(hostname: string): Promise<{ ok: boolean; ips: string[]; reason?: string }> {
  try {
    const [v4, v6] = await Promise.allSettled([dns.resolve4(hostname), dns.resolve6(hostname)]);
    const ips: string[] = [];
    if (v4.status === 'fulfilled') ips.push(...v4.value);
    if (v6.status === 'fulfilled') ips.push(...v6.value);
    if (ips.length === 0) return { ok: false, ips: [], reason: `No DNS records resolved for ${hostname}.` };
    const blocked = ips.find((ip) => isBlockedIp(ip));
    if (blocked) return { ok: false, ips, reason: `Resolved IP ${blocked} is in a blocked range.` };
    return { ok: true, ips };
  } catch (err) {
    return { ok: false, ips: [], reason: err instanceof Error ? err.message : 'DNS lookup failed.' };
  }
}
