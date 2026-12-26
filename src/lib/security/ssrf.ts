import dns from 'node:dns/promises';
import net from 'node:net';

export interface SsrfValidationResult {
  allowed: boolean;
  reason?: string;
  normalizedUrl?: string;
  hostname?: string;
  resolvedIps?: string[];
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  '169.254.169.254',
  '100.100.100.200',
  '0.0.0.0',
  '::1',
]);

function ipv4ToLong(ip: string): number {
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inCidr4(ipLong: number, baseIp: string, prefix: number): boolean {
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipLong & mask) === (ipv4ToLong(baseIp) & mask);
}

export function isPrivateOrReservedIp(ip: string): { blocked: boolean; reason?: string } {
  const cleaned = ip.trim().toLowerCase().replace(/^\[|\]$/g, '');

  // Handle IPv4-mapped IPv6 like ::ffff:127.0.0.1
  if (cleaned.startsWith('::ffff:')) {
    const v4 = cleaned.slice(7);
    if (net.isIPv4(v4)) {
      return isPrivateOrReservedIp(v4);
    }
  }

  if (net.isIPv4(cleaned)) {
    const n = ipv4ToLong(cleaned);
    const checks: [string, number, string][] = [
      ['0.0.0.0', 8, 'Unspecified network (0.0.0.0/8)'],
      ['10.0.0.0', 8, 'RFC 1918 private network (10.0.0.0/8)'],
      ['100.64.0.0', 10, 'Carrier-grade NAT (100.64.0.0/10)'],
      ['127.0.0.0', 8, 'Loopback range (127.0.0.0/8)'],
      ['169.254.0.0', 16, 'Link-local / Cloud Metadata (169.254.0.0/16)'],
      ['172.16.0.0', 12, 'RFC 1918 private network (172.16.0.0/12)'],
      ['192.0.0.0', 24, 'IETF protocol assignments (192.0.0.0/24)'],
      ['192.0.2.0', 24, 'TEST-NET-1 (192.0.2.0/24)'],
      ['192.168.0.0', 16, 'RFC 1918 private network (192.168.0.0/16)'],
      ['198.18.0.0', 15, 'Benchmarking range (198.18.0.0/15)'],
      ['224.0.0.0', 4, 'Multicast range (224.0.0.0/4)'],
      ['240.0.0.0', 4, 'Reserved / Broadcast (240.0.0.0/4)'],
    ];
    for (const [base, prefix, label] of checks) {
      if (inCidr4(n, base, prefix)) {
        return { blocked: true, reason: `Blocked IPv4 target: ${label}` };
      }
    }
    return { blocked: false };
  }

  if (net.isIPv6(cleaned)) {
    if (cleaned === '::' || cleaned === '::1') {
      return { blocked: true, reason: 'Blocked IPv6 unspecified or loopback address' };
    }
    if (cleaned.startsWith('fe80:') || cleaned.startsWith('fe9') || cleaned.startsWith('fea') || cleaned.startsWith('feb')) {
      return { blocked: true, reason: 'Blocked IPv6 link-local range (fe80::/10)' };
    }
    if (cleaned.startsWith('fc') || cleaned.startsWith('fd')) {
      return { blocked: true, reason: 'Blocked IPv6 unique local address (fc00::/7)' };
    }
    if (cleaned.startsWith('ff')) {
      return { blocked: true, reason: 'Blocked IPv6 multicast range (ff00::/8)' };
    }
    return { blocked: false };
  }

  return { blocked: true, reason: 'Malformed IP literal' };
}

/**
 * Validates a target URL before any outbound connection.
 * Enforces scheme allowlist, strips userinfo, blocks internal/cloud-metadata hostnames,
 * resolves DNS and rejects private/reserved IPs to prevent SSRF & DNS rebinding.
 */
export async function validateOutboundUrl(
  rawUrl: string,
  options: { resolveDns?: boolean } = { resolveDns: true }
): Promise<SsrfValidationResult> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { allowed: false, reason: 'Malformed URL syntax' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      allowed: false,
      reason: `Disallowed URI scheme "${parsed.protocol}" (only http: and https: permitted)`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      allowed: false,
      reason: 'Embedded credentials in URL userinfo are forbidden',
    };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname) {
    return { allowed: false, reason: 'Empty hostname' };
  }

  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.arpa')
  ) {
    return {
      allowed: false,
      reason: `Blocked internal/reserved hostname "${hostname}"`,
    };
  }

  // If hostname is a direct IP literal (decimal, hex, or dotted)
  const ipLiteralCheck = net.isIP(hostname.replace(/^\[|\]$/g, ''));
  if (ipLiteralCheck !== 0) {
    const check = isPrivateOrReservedIp(hostname);
    if (check.blocked) {
      return { allowed: false, reason: check.reason };
    }
    return {
      allowed: true,
      normalizedUrl: parsed.toString(),
      hostname,
      resolvedIps: [hostname],
    };
  }

  // Reject integer/octal/hex IP obfuscation like http://2130706433 or http://0x7f000001
  if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(hostname)) {
    return {
      allowed: false,
      reason: `Numeric/obfuscated IP literal "${hostname}" blocked by SSRF policy`,
    };
  }

  if (!options.resolveDns) {
    return {
      allowed: true,
      normalizedUrl: parsed.toString(),
      hostname,
      resolvedIps: [],
    };
  }

  try {
    const records = await Promise.race([
      dns.lookup(hostname, { all: true, verbatim: true }),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('DNS lookup timeout')), 2500)
      ),
    ]);

    if (!records || records.length === 0) {
      return { allowed: false, reason: 'DNS resolution returned no addresses' };
    }

    const ips: string[] = [];
    for (const rec of records) {
      const check = isPrivateOrReservedIp(rec.address);
      if (check.blocked) {
        return {
          allowed: false,
          reason: `DNS resolved "${hostname}" to forbidden address ${rec.address} (${check.reason})`,
        };
      }
      ips.push(rec.address);
    }

    return {
      allowed: true,
      normalizedUrl: parsed.toString(),
      hostname,
      resolvedIps: ips,
    };
  } catch (err) {
    return {
      allowed: false,
      reason: err instanceof Error ? err.message : 'DNS resolution failure',
    };
  }
}

/**
 * Controlled passive fetch with redirect-hop SSRF re-validation,
 * strict timeout, size cap, and zero credentials/cookies forwarded.
 */
export async function safePassiveFetch(
  targetUrl: string,
  maxHops = 5
): Promise<{
  ok: boolean;
  finalUrl: string;
  httpStatus: number | null;
  redirectChain: { url: string; status: number }[];
  bodyText: string;
  headers: Record<string, string>;
  blockedBySsrf: boolean;
  failureReason: string | null;
}> {
  let currentUrl = targetUrl;
  const redirectChain: { url: string; status: number }[] = [];
  const visited = new Set<string>();

  for (let hop = 0; hop <= maxHops; hop++) {
    const check = await validateOutboundUrl(currentUrl, { resolveDns: true });
    if (!check.allowed || !check.normalizedUrl) {
      return {
        ok: false,
        finalUrl: currentUrl,
        httpStatus: null,
        redirectChain,
        bodyText: '',
        headers: {},
        blockedBySsrf: true,
        failureReason: check.reason ?? 'Blocked by SSRF policy',
      };
    }

    if (visited.has(check.normalizedUrl)) {
      return {
        ok: false,
        finalUrl: check.normalizedUrl,
        httpStatus: null,
        redirectChain,
        bodyText: '',
        headers: {},
        blockedBySsrf: false,
        failureReason: 'Redirect loop detected',
      };
    }
    visited.add(check.normalizedUrl);

    try {
      const response = await fetch(check.normalizedUrl, {
        method: 'GET',
        redirect: 'manual',
        credentials: 'omit',
        headers: {
          'User-Agent': 'NCRP-Sentinel-PassiveInspector/1.0 (+sandboxed-readonly)',
          Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
        },
        signal: AbortSignal.timeout(4500),
      });

      const status = response.status;
      if (status >= 300 && status < 400) {
        const loc = response.headers.get('location');
        if (!loc) {
          return {
            ok: false,
            finalUrl: check.normalizedUrl,
            httpStatus: status,
            redirectChain,
            bodyText: '',
            headers: {},
            blockedBySsrf: false,
            failureReason: `HTTP ${status} redirect without Location header`,
          };
        }
        redirectChain.push({ url: check.normalizedUrl, status });
        currentUrl = new URL(loc, check.normalizedUrl).toString();
        continue;
      }

      // Cap read body at 512 KB to prevent memory exhaustion
      const reader = response.body?.getReader();
      let received = 0;
      const chunks: Uint8Array[] = [];
      const MAX_BYTES = 512 * 1024;

      if (reader) {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            received += value.byteLength;
            if (received > MAX_BYTES) {
              chunks.push(value.slice(0, Math.max(0, MAX_BYTES - (received - value.byteLength))));
              await reader.cancel();
              break;
            }
            chunks.push(value);
          }
        }
      }

      const bodyText = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
      const headers: Record<string, string> = {};
      for (const key of ['content-type', 'server', 'x-frame-options', 'strict-transport-security']) {
        const val = response.headers.get(key);
        if (val) headers[key] = val;
      }

      return {
        ok: status >= 200 && status < 400,
        finalUrl: check.normalizedUrl,
        httpStatus: status,
        redirectChain,
        bodyText,
        headers,
        blockedBySsrf: false,
        failureReason: status >= 400 ? `HTTP ${status}` : null,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Network fetch failure';
      return {
        ok: false,
        finalUrl: check.normalizedUrl,
        httpStatus: null,
        redirectChain,
        bodyText: '',
        headers: {},
        blockedBySsrf: false,
        failureReason: message.includes('timeout') ? 'Timeout' : message,
      };
    }
  }

  return {
    ok: false,
    finalUrl: currentUrl,
    httpStatus: null,
    redirectChain,
    bodyText: '',
    headers: {},
    blockedBySsrf: false,
    failureReason: 'Max redirect hops exceeded',
  };
}
