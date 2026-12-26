import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getPlatformState, recordAudit, savePlatformState } from '@/lib/db/store';
import { extractIndicatorsFromText } from '@/lib/engines/extractor';
import { orchestrateFullInvestigation } from '@/lib/engines/mcpAgents';
import { canAccessCase, requireAuthorized } from '@/lib/security/auth';
import { sha256Hex } from '@/lib/security/crypto';
import { sanitizeUntrustedText } from '@/lib/security/sanitizer';
import type { ComplaintRecord, InvestigationBundle } from '@/lib/types';

export const runtime = 'nodejs';

const CreateComplaintSchema = z.object({
  ncrpReference: z.string().trim().min(3).max(60),
  categoryReported: z.string().trim().min(2).max(120),
  narrative: z.string().trim().min(10).max(5000),
  suspectDetails: z.string().trim().max(2000).optional().default(''),
  amountReportedInr: z.number().min(0).max(1_000_000_000).optional().default(0),
  liveNetwork: z.boolean().optional().default(false),
});

export async function GET(req: NextRequest) {
  const auth = await requireAuthorized(req, { permission: 'complaint:read', requireCsrf: false });
  if (!auth.ok) return auth.response;

  const state = await getPlatformState();
  // Enforce case-level authorization to prevent cross-case data leakage (§21)
  const scoped = state.investigations.filter((inv) =>
    canAccessCase(auth.session, inv.complaint.complaintId)
  );

  const hiddenCount = state.investigations.length - scoped.length;

  return NextResponse.json(
    {
      investigations: scoped,
      hiddenByCaseScope: hiddenCount,
      riskConfig: state.riskConfig,
      monitoring: state.monitoring.filter((m) =>
        scoped.some((inv) => inv.indicator.indicatorId === m.indicatorId)
      ),
      blacklistedDomains: state.blacklistedDomains,
    },
    { status: 200, headers: { 'Cache-Control': 'no-store' } }
  );
}

export async function POST(req: NextRequest) {
  const auth = await requireAuthorized(req, {
    permission: 'complaint:ingest',
    requireCsrf: true,
    rateLimitMax: 25,
  });
  if (!auth.ok) return auth.response;

  let rawBody: unknown;
  try {
    rawBody = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const parsed = CreateComplaintSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Validation failed', issues: parsed.error.issues },
      { status: 400 }
    );
  }

  const state = await getPlatformState();
  const sanNar = sanitizeUntrustedText(parsed.data.narrative);
  const sanSus = sanitizeUntrustedText(parsed.data.suspectDetails);
  const injectionFindings = [...sanNar.findings, ...sanSus.findings];

  if (injectionFindings.length > 0) {
    state.securityStats.promptInjectionBlockedCount += 1;
    recordAudit(state, {
      userId: auth.session.userId,
      username: auth.session.username,
      role: auth.session.role,
      action: 'PROMPT_INJECTION_QUARANTINED',
      target: parsed.data.ncrpReference,
      details: `Sanitizer quarantined adversarial payload: ${injectionFindings.join('; ')}`,
      severity: 'SECURITY_BLOCK',
    });
  }

  const complaintId = `CMP-${sha256Hex(`${parsed.data.ncrpReference}:${Date.now()}`).slice(0, 8).toUpperCase()}`;
  const complaint: ComplaintRecord = {
    complaintId,
    ncrpReference: sanitizeUntrustedText(parsed.data.ncrpReference, 80).cleanText,
    reportedDate: new Date().toISOString().slice(0, 10),
    categoryReported: sanitizeUntrustedText(parsed.data.categoryReported, 120).cleanText,
    narrative: sanNar.cleanText,
    suspectDetails: sanSus.cleanText,
    importBatchId: `MANUAL-${new Date().toISOString().slice(0, 10)}`,
    sourceRow: 1,
    amountReportedInr: parsed.data.amountReportedInr,
    promptInjectionDetected: injectionFindings.length > 0,
    sanitizationNotes: injectionFindings,
    createdAt: new Date().toISOString(),
  };

  const extracted = extractIndicatorsFromText(
    complaint.complaintId,
    complaint.narrative,
    complaint.suspectDetails
  );

  if (extracted.length === 0) {
    return NextResponse.json(
      {
        error: 'No cyber indicators extracted',
        detail: 'Include at least one URL, domain, email, phone, UPI ID, or social handle.',
      },
      { status: 422 }
    );
  }

  const primaryInd = extracted.find((i) => i.type === 'URL' || i.type === 'DOMAIN') ?? extracted[0];
  const blacklistSet = new Set(state.blacklistedDomains.map((d) => d.toLowerCase()));
  const priorCount = state.investigations.filter(
    (inv) => inv.indicator.normalizedValue === primaryInd.normalizedValue
  ).length;

  const orch = await orchestrateFullInvestigation({
    complaint,
    indicator: primaryInd,
    config: state.riskConfig,
    existingBlacklistedDomains: blacklistSet,
    priorComplaintCount: priorCount,
    liveNetwork: parsed.data.liveNetwork,
  });

  if (orch.websiteAnalysis.accessStatus === 'Blocked by SSRF policy') {
    state.securityStats.ssrfBlockedCount += 1;
    recordAudit(state, {
      userId: auth.session.userId,
      username: auth.session.username,
      role: auth.session.role,
      action: 'SSRF_TARGET_BLOCKED',
      target: primaryInd.normalizedValue,
      details: `Blocked unsafe outbound target: ${orch.websiteAnalysis.failureReason}`,
      severity: 'SECURITY_BLOCK',
    });
  }

  const bundle: InvestigationBundle = {
    indicator: primaryInd,
    complaint,
    ...orch,
    review: {
      reviewId: `REV-${primaryInd.indicatorId}`,
      indicatorId: primaryInd.indicatorId,
      complaintId: complaint.complaintId,
      reviewerId: 'UNASSIGNED',
      reviewerName: 'Pending Assignment',
      decision: 'Pending',
      aiRecommendedCategory: orch.riskAssessment.recommendedCategory,
      verifiedCategory: orch.riskAssessment.recommendedCategory,
      confirmedRedFlagIds: [],
      remarks: 'Awaiting Cyber Patrolling Officer verification.',
      supportingRefs: orch.evidenceFiles.slice(0, 2).map((e) => e.evidenceId),
      reviewedAt: new Date().toISOString(),
    },
    notices: [],
    monitoring: null,
  };

  state.investigations.unshift(bundle);
  savePlatformState(state);

  recordAudit(state, {
    userId: auth.session.userId,
    username: auth.session.username,
    role: auth.session.role,
    action: 'COMPLAINT_ORCHESTRATED',
    target: complaint.ncrpReference,
    details: `Extracted ${extracted.length} indicator(s); risk score ${orch.riskAssessment.overallScore}/100 (${orch.riskAssessment.riskLevel}).`,
    severity: 'INFO',
  });

  return NextResponse.json(
    {
      investigation: bundle,
      allExtractedIndicators: extracted,
    },
    { status: 201 }
  );
}
