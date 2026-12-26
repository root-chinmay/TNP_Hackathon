import { NextRequest, NextResponse } from 'next/server';
import { getPlatformState, recordAudit } from '@/lib/db/store';
import { getActiveSession, getSessionCookieName, validateFetchMetadata } from '@/lib/security/auth';

export const runtime = 'nodejs';

export async function POST(req: NextRequest) {
  const fetchCheck = validateFetchMetadata(req);
  if (!fetchCheck.ok) {
    return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
  }

  const session = await getActiveSession();
  if (session) {
    const state = await getPlatformState();
    recordAudit(state, {
      userId: session.userId,
      username: session.username,
      role: session.role,
      action: 'LOGOUT',
      target: session.userId,
      details: 'Session terminated with Clear-Site-Data.',
      severity: 'INFO',
    });
  }

  const res = NextResponse.json(
    { ok: true },
    {
      status: 200,
      headers: {
        'Clear-Site-Data': '"cookies", "storage", "cache"',
        'Cache-Control': 'no-store',
      },
    }
  );

  res.cookies.set(getSessionCookieName(), '', {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: '/',
    maxAge: 0,
  });

  return res;
}
