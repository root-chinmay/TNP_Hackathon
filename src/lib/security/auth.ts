import { cookies } from 'next/headers';
import { NextRequest, NextResponse } from 'next/server';
import type { SessionPayload, UserRole } from '../types';
import { timingSafeEqualStr, verifySessionToken } from './crypto';
import { checkRateLimit } from './rateLimit';

export function isHttpsRequest(req: NextRequest): boolean {
  return (
    req.nextUrl.protocol === 'https:' ||
    req.headers.get('x-forwarded-proto')?.split(',')[0].trim() === 'https'
  );
}

export function getSessionCookieName(isHttps = process.env.NODE_ENV === 'production'): string {
  // __Host- prefix requires HTTPS Secure attribute; use ncrp_session on plain HTTP
  return isHttps ? '__Host-ncrp_session' : 'ncrp_session';
}

export type Permission =
  | 'complaint:read'
  | 'complaint:ingest'
  | 'agent:execute'
  | 'website:inspect'
  | 'review:decide'
  | 'review:remark'
  | 'notice:generate'
  | 'monitoring:manage'
  | 'rules:configure'
  | 'audit:read'
  | 'security:test'
  | 'export:download';

const ROLE_PERMISSIONS: Record<UserRole, Set<Permission>> = {
  ADMIN: new Set<Permission>([
    'complaint:read',
    'complaint:ingest',
    'agent:execute',
    'website:inspect',
    'review:decide',
    'review:remark',
    'notice:generate',
    'monitoring:manage',
    'rules:configure',
    'audit:read',
    'security:test',
    'export:download',
  ]),
  OFFICER: new Set<Permission>([
    'complaint:read',
    'complaint:ingest',
    'agent:execute',
    'website:inspect',
    'review:decide',
    'review:remark',
    'notice:generate',
    'monitoring:manage',
    'audit:read',
    'security:test',
    'export:download',
  ]),
  ANALYST: new Set<Permission>([
    'complaint:read',
    'review:remark',
    'audit:read',
    'security:test',
    'export:download',
  ]),
};

export function hasPermission(role: UserRole, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role]?.has(permission) ?? false;
}

export function canAccessCase(session: SessionPayload, complaintId: string): boolean {
  if (session.assignedCases.includes('ALL')) return true;
  return session.assignedCases.includes(complaintId);
}

export function getClientIp(req: NextRequest): string {
  const fwd = req.headers.get('x-forwarded-for');
  if (fwd) return fwd.split(',')[0].trim();
  return req.headers.get('x-real-ip') ?? '127.0.0.1';
}

/**
 * Enforces Fetch Metadata resource isolation + Origin verification before auth checks.
 */
export function validateFetchMetadata(req: NextRequest): { ok: boolean; reason?: string } {
  const site = req.headers.get('sec-fetch-site');
  if (site && !['same-origin', 'none'].includes(site)) {
    // Reject cross-site or untrusted same-site subdomain API requests
    return { ok: false, reason: `Cross-site request blocked by Fetch Metadata (Sec-Fetch-Site: ${site})` };
  }

  const method = req.method.toUpperCase();
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const origin = req.headers.get('origin');
    const host = req.headers.get('host');
    if (origin && host) {
      try {
        const originHost = new URL(origin).host;
        if (originHost !== host) {
          return { ok: false, reason: `Origin mismatch (${originHost} !== ${host})` };
        }
      } catch {
        return { ok: false, reason: 'Malformed Origin header' };
      }
    }
  }
  return { ok: true };
}

export async function getActiveSession(): Promise<SessionPayload | null> {
  const cookieStore = await cookies();
  const hostToken = cookieStore.get('__Host-ncrp_session')?.value;
  if (hostToken) {
    const parsed = verifySessionToken(hostToken);
    if (parsed) return parsed;
  }
  const stdToken = cookieStore.get('ncrp_session')?.value;
  return verifySessionToken(stdToken);
}

export interface AuthGuardOptions {
  permission?: Permission;
  requireCsrf?: boolean;
  rateLimitMax?: number;
}

export async function requireAuthorized(
  req: NextRequest,
  options: AuthGuardOptions = {}
): Promise<
  | { ok: true; session: SessionPayload; ip: string }
  | { ok: false; response: NextResponse }
> {
  const ip = getClientIp(req);

  // 1. Fetch Metadata / Origin check BEFORE authentication (prevents timing leaks)
  const fetchCheck = validateFetchMetadata(req);
  if (!fetchCheck.ok) {
    return {
      ok: false,
      response: NextResponse.json(
        { error: 'Forbidden', detail: fetchCheck.reason },
        {
          status: 403,
          headers: { Vary: 'Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site' },
        }
      ),
    };
  }

  // 2. Rate limiting
  const limit = checkRateLimit(`api:${ip}:${req.nextUrl.pathname}`, options.rateLimitMax ?? 60, 60_000);
  if (!limit.allowed) {
    return {
      ok: false,
      response: NextResponse.json(
        { error: 'Too Many Requests', retryAfterSeconds: limit.retryAfterSeconds },
        { status: 429, headers: { 'Retry-After': String(limit.retryAfterSeconds) } }
      ),
    };
  }

  // 3. Session cookie verification
  const session = await getActiveSession();
  if (!session) {
    return {
      ok: false,
      response: NextResponse.json(
        { error: 'Unauthorized', detail: 'Active authenticated session required' },
        { status: 401 }
      ),
    };
  }

  // 4. Anti-CSRF token verification on state-mutating requests
  const method = req.method.toUpperCase();
  const needsCsrf = options.requireCsrf ?? ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
  if (needsCsrf) {
    const headerToken = req.headers.get('x-csrf-token') ?? '';
    if (!headerToken || !timingSafeEqualStr(headerToken, session.csrfToken)) {
      return {
        ok: false,
        response: NextResponse.json(
          { error: 'Forbidden', detail: 'Invalid or missing CSRF token' },
          { status: 403 }
        ),
      };
    }
  }

  // 5. Role-based permission check
  if (options.permission && !hasPermission(session.role, options.permission)) {
    return {
      ok: false,
      response: NextResponse.json(
        {
          error: 'Forbidden',
          detail: `Role "${session.role}" lacks required permission "${options.permission}"`,
        },
        { status: 403 }
      ),
    };
  }

  return { ok: true, session, ip };
}
