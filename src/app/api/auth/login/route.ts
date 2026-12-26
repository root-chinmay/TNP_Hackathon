import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getPlatformState, recordAudit, savePlatformState } from '@/lib/db/store';
import {
  getClientIp,
  getSessionCookieName,
  isHttpsRequest,
  validateFetchMetadata,
} from '@/lib/security/auth';
import {
  generateCsrfToken,
  signSessionToken,
  verifyPassword,
} from '@/lib/security/crypto';
import { checkRateLimit } from '@/lib/security/rateLimit';

export const runtime = 'nodejs';

const LoginSchema = z.object({
  username: z.string().trim().min(2).max(64),
  password: z.string().min(6).max(128),
});

export async function POST(req: NextRequest) {
  const fetchCheck = validateFetchMetadata(req);
  if (!fetchCheck.ok) {
    return NextResponse.json(
      { error: 'Forbidden', detail: fetchCheck.reason },
      { status: 403, headers: { Vary: 'Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site' } }
    );
  }

  const ip = getClientIp(req);
  const rate = checkRateLimit(`login:${ip}`, 15, 60_000);
  if (!rate.allowed) {
    return NextResponse.json(
      {
        error: 'Rate limit exceeded',
        detail: `Too many authentication attempts. Retry in ${rate.retryAfterSeconds}s.`,
      },
      { status: 429, headers: { 'Retry-After': String(rate.retryAfterSeconds) } }
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON payload' }, { status: 400 });
  }

  const parsed = LoginSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid credentials format' }, { status: 400 });
  }

  const state = await getPlatformState();
  const user = state.users.find(
    (u) => u.username.toLowerCase() === parsed.data.username.toLowerCase()
  );

  if (!user) {
    state.securityStats.authBlockedCount++;
    recordAudit(state, {
      userId: 'UNKNOWN',
      username: parsed.data.username,
      role: 'SYSTEM',
      action: 'LOGIN_FAILED_UNKNOWN_USER',
      target: ip,
      details: `Rejected login attempt for unknown username "${parsed.data.username}" from ${ip}.`,
      severity: 'WARN',
    });
    return NextResponse.json({ error: 'Invalid username or password' }, { status: 401 });
  }

  if (user.lockedUntil && Date.now() < user.lockedUntil) {
    const waitSec = Math.ceil((user.lockedUntil - Date.now()) / 1000);
    state.securityStats.authBlockedCount++;
    recordAudit(state, {
      userId: user.userId,
      username: user.username,
      role: user.role,
      action: 'LOGIN_BLOCKED_LOCKOUT',
      target: ip,
      details: `Account temporarily locked due to repeated failed attempts (${waitSec}s remaining).`,
      severity: 'SECURITY_BLOCK',
    });
    return NextResponse.json(
      { error: `Account temporarily locked. Try again in ${waitSec}s.` },
      { status: 423 }
    );
  }

  const valid = verifyPassword(parsed.data.password, user.passwordHash);
  if (!valid) {
    user.failedAttempts += 1;
    if (user.failedAttempts >= 5) {
      user.lockedUntil = Date.now() + 120_000;
      user.failedAttempts = 0;
    }
    state.securityStats.authBlockedCount++;
    savePlatformState(state);
    recordAudit(state, {
      userId: user.userId,
      username: user.username,
      role: user.role,
      action: 'LOGIN_FAILED_BAD_PASSWORD',
      target: ip,
      details: `Failed password check from ${ip} (attempt counter: ${user.failedAttempts}/5).`,
      severity: 'WARN',
    });
    return NextResponse.json({ error: 'Invalid username or password' }, { status: 401 });
  }

  user.failedAttempts = 0;
  user.lockedUntil = null;
  const now = Date.now();
  const csrfToken = generateCsrfToken();
  const sessionToken = signSessionToken({
    userId: user.userId,
    username: user.username,
    displayName: user.displayName,
    badgeNumber: user.badgeNumber,
    role: user.role,
    assignedCases: user.assignedCases,
    csrfToken,
    iat: now,
    exp: now + 8 * 3600_000,
  });

  recordAudit(state, {
    userId: user.userId,
    username: user.username,
    role: user.role,
    action: 'LOGIN_SUCCESS',
    target: ip,
    details: `Authenticated session issued for ${user.displayName} (${user.role}).`,
    severity: 'INFO',
  });

  const res = NextResponse.json(
    {
      authenticated: true,
      user: {
        userId: user.userId,
        username: user.username,
        displayName: user.displayName,
        badgeNumber: user.badgeNumber,
        role: user.role,
        assignedCases: user.assignedCases,
      },
      csrfToken,
    },
    { status: 200, headers: { 'Cache-Control': 'no-store' } }
  );

  const https = isHttpsRequest(req);
  res.cookies.set(getSessionCookieName(https), sessionToken, {
    httpOnly: true,
    sameSite: 'lax',
    secure: https,
    path: '/',
    maxAge: 8 * 3600,
  });

  return res;
}
