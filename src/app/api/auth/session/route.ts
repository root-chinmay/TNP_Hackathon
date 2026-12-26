import { NextResponse } from 'next/server';
import { getActiveSession } from '@/lib/security/auth';

export const runtime = 'nodejs';

export async function GET() {
  const session = await getActiveSession();
  if (!session) {
    return NextResponse.json(
      { authenticated: false, user: null },
      {
        status: 200,
        headers: {
          'Cache-Control': 'no-store',
          'Cross-Origin-Resource-Policy': 'same-origin',
        },
      }
    );
  }

  return NextResponse.json(
    {
      authenticated: true,
      user: {
        userId: session.userId,
        username: session.username,
        displayName: session.displayName,
        badgeNumber: session.badgeNumber,
        role: session.role,
        assignedCases: session.assignedCases,
      },
      csrfToken: session.csrfToken,
    },
    {
      status: 200,
      headers: {
        'Cache-Control': 'no-store',
        'Cross-Origin-Resource-Policy': 'same-origin',
      },
    }
  );
}
