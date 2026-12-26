import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getPlatformState, recordAudit, savePlatformState } from '@/lib/db/store';
import { canAccessCase, hasPermission, requireAuthorized } from '@/lib/security/auth';
import { sanitizeUntrustedText } from '@/lib/security/sanitizer';
import type { HumanDecision, WebsiteCategory } from '@/lib/types';

export const runtime = 'nodejs';

const ReviewSchema = z.object({
  decision: z.enum([
    'Pending',
    'Confirmed',
    'Rejected',
    'Modified',
    'Requires Further Examination',
    'Benign / False Positive',
  ]),
  verifiedCategory: z.string().min(2).max(120),
  confirmedRedFlagIds: z.array(z.string().max(64)).max(50).optional().default([]),
  remarks: z.string().trim().min(3).max(2000),
  supportingRefs: z.array(z.string().max(128)).max(20).optional().default([]),
});

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  const auth = await requireAuthorized(req, {
    permission: 'review:remark',
    requireCsrf: true,
    rateLimitMax: 30,
  });
  if (!auth.ok) return auth.response;

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON payload' }, { status: 400 });
  }

  const parsed = ReviewSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Validation failed', issues: parsed.error.issues },
      { status: 400 }
    );
  }

  const state = await getPlatformState();
  const inv = state.investigations.find(
    (item) => item.indicator.indicatorId === id || item.complaint.complaintId === id
  );

  if (!inv) {
    return NextResponse.json({ error: 'Investigation not found' }, { status: 404 });
  }

  if (!canAccessCase(auth.session, inv.complaint.complaintId)) {
    recordAudit(state, {
      userId: auth.session.userId,
      username: auth.session.username,
      role: auth.session.role,
      action: 'RBAC_CASE_SCOPE_DENIED',
      target: inv.complaint.complaintId,
      details: `Blocked cross-case access attempt by ${auth.session.username} on ${inv.complaint.complaintId}.`,
      severity: 'SECURITY_BLOCK',
    });
    return NextResponse.json(
      { error: 'Forbidden: case outside assigned scope' },
      { status: 403 }
    );
  }

  const isFinalDecision = parsed.data.decision !== 'Pending' && parsed.data.decision !== 'Requires Further Examination';
  if (isFinalDecision && !hasPermission(auth.session.role, 'review:decide')) {
    recordAudit(state, {
      userId: auth.session.userId,
      username: auth.session.username,
      role: auth.session.role,
      action: 'RBAC_DECISION_DENIED',
      target: inv.indicator.indicatorId,
      details: `Role ${auth.session.role} attempted final verification decision "${parsed.data.decision}".`,
      severity: 'SECURITY_BLOCK',
    });
    return NextResponse.json(
      {
        error: 'Forbidden',
        detail: 'Analysts may add remarks or request further examination, but final classification requires an Officer or Admin.',
      },
      { status: 403 }
    );
  }

  const cleanRemarks = sanitizeUntrustedText(parsed.data.remarks, 2000).cleanText;
  inv.review = {
    ...inv.review,
    reviewerId: auth.session.userId,
    reviewerName: `${auth.session.displayName} (${auth.session.badgeNumber})`,
    decision: parsed.data.decision as HumanDecision,
    verifiedCategory: sanitizeUntrustedText(parsed.data.verifiedCategory, 120).cleanText as WebsiteCategory,
    confirmedRedFlagIds: parsed.data.confirmedRedFlagIds,
    remarks: cleanRemarks,
    supportingRefs: parsed.data.supportingRefs.length > 0 ? parsed.data.supportingRefs : inv.review.supportingRefs,
    reviewedAt: new Date().toISOString(),
  };

  if (parsed.data.decision === 'Benign / False Positive') {
    inv.indicator.status = 'Whitelisted / Benign';
  } else if (parsed.data.decision === 'Confirmed' || parsed.data.decision === 'Modified') {
    if (!state.blacklistedDomains.includes(inv.domainIntel.domain)) {
      state.blacklistedDomains.push(inv.domainIntel.domain);
    }
    inv.indicator.status = 'Previously Actioned';
  }

  savePlatformState(state);

  recordAudit(state, {
    userId: auth.session.userId,
    username: auth.session.username,
    role: auth.session.role,
    action: 'HUMAN_VERIFICATION_UPDATED',
    target: inv.indicator.indicatorId,
    details: `Decision="${inv.review.decision}", Category="${inv.review.verifiedCategory}", ConfirmedFlags=${inv.review.confirmedRedFlagIds.length}.`,
    severity: 'INFO',
  });

  return NextResponse.json({ review: inv.review, indicatorStatus: inv.indicator.status }, { status: 200 });
}
