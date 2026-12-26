import { NextRequest, NextResponse } from 'next/server';
import { getPlatformState, recordAudit } from '@/lib/db/store';
import {
  getActiveSession,
  getSessionCookieName,
  isHttpsRequest,
  validateFetchMetadata,
} from '@/lib/security/auth';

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

  const https = isHttpsRequest(req);
  res.cookies.set(getSessionCookieName(https), '', {
    httpOnly: true,
    sameSite: 'lax',
    secure: https,
    path: '/',
    maxAge: 0,
  });
  if (!https) {
    res.cookies.set('__Host-ncrp_session', '', {
      httpOnly: true,
      sameSite: 'lax',
      secure: true,
      path: '/',
      maxAge: 0,
    });
  } else {
    res.cookies.set('ncrp_session', '', {
      httpOnly: true,
      sameSite: 'lax',
      secure: false,
      path: '/',
      maxAge: 0,
    });
  }

  return res;
}
