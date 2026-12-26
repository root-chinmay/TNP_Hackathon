import { NextRequest, NextResponse } from 'next/server';
import { getPlatformState, recordAudit, savePlatformState } from '@/lib/db/store';
import { createNoticeRecord, generateNoticeDocxBuffer } from '@/lib/engines/reports';
import { canAccessCase, requireAuthorized } from '@/lib/security/auth';

export const runtime = 'nodejs';

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  const auth = await requireAuthorized(req, {
    permission: 'notice:generate',
    requireCsrf: true,
    rateLimitMax: 20,
  });
  if (!auth.ok) return auth.response;

  const state = await getPlatformState();
  const inv = state.investigations.find(
    (item) => item.indicator.indicatorId === id || item.complaint.complaintId === id
  );

  if (!inv) {
    return NextResponse.json({ error: 'Investigation not found' }, { status: 404 });
  }

  if (!canAccessCase(auth.session, inv.complaint.complaintId)) {
    return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
  }

  // Mandatory Human Verification Gate (§9-10 of System Design)
  if (inv.review.decision !== 'Confirmed' && inv.review.decision !== 'Modified') {
    recordAudit(state, {
      userId: auth.session.userId,
      username: auth.session.username,
      role: auth.session.role,
      action: 'NOTICE_BLOCKED_UNVERIFIED',
      target: inv.indicator.indicatorId,
      details: `Blocked Section 79(3)(b) notice draft because human verification status is "${inv.review.decision}".`,
      severity: 'SECURITY_BLOCK',
    });
    return NextResponse.json(
      {
        error: 'Human Verification Required',
        detail: `Section 79(3)(b) draft notices require Confirmed or Modified officer verification first (current status: "${inv.review.decision}").`,
      },
      { status: 409 }
    );
  }

  const notice = createNoticeRecord(inv, `${auth.session.displayName} (${auth.session.badgeNumber})`);
  inv.notices.unshift(notice);
  savePlatformState(state);

  recordAudit(state, {
    userId: auth.session.userId,
    username: auth.session.username,
    role: auth.session.role,
    action: 'SECTION_79_DRAFT_GENERATED',
    target: notice.noticeId,
    details: `Generated draft Section 79(3)(b) notice for ${inv.domainIntel.domain} (SHA-256: ${notice.sha256.slice(0, 16)}…).`,
    severity: 'INFO',
  });

  return NextResponse.json({ notice }, { status: 201 });
}

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  const auth = await requireAuthorized(req, {
    permission: 'export:download',
    requireCsrf: false,
  });
  if (!auth.ok) return auth.response;

  const state = await getPlatformState();
  const inv = state.investigations.find(
    (item) => item.indicator.indicatorId === id || item.complaint.complaintId === id
  );

  if (!inv) {
    return NextResponse.json({ error: 'Investigation not found' }, { status: 404 });
  }
  if (!canAccessCase(auth.session, inv.complaint.complaintId)) {
    return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
  }
  if (inv.review.decision !== 'Confirmed' && inv.review.decision !== 'Modified') {
    return NextResponse.json(
      { error: 'Human Verification Required before exporting draft notice' },
      { status: 409 }
    );
  }

  const latest = inv.notices[0] ?? createNoticeRecord(inv, auth.session.displayName);
  const format = req.nextUrl.searchParams.get('format') ?? 'docx';

  if (format === 'docx') {
    const docx = await generateNoticeDocxBuffer(
      `DRAFT SECTION 79(3)(b) NOTICE — ${inv.domainIntel.domain}`,
      latest.noticeText
    );
    return new NextResponse(new Uint8Array(docx), {
      status: 200,
      headers: {
        'Content-Type': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        'Content-Disposition': `attachment; filename="Section79_3b_Draft_${inv.complaint.ncrpReference}.docx"`,
        'X-Content-Type-Options': 'nosniff',
      },
    });
  }

  return new NextResponse(latest.noticeText, {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Content-Disposition': `attachment; filename="Section79_3b_Draft_${inv.complaint.ncrpReference}.txt"`,
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
