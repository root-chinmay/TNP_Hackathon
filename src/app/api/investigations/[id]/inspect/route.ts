import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getPlatformState, recordAudit, savePlatformState } from '@/lib/db/store';
import { orchestrateFullInvestigation } from '@/lib/engines/mcpAgents';
import { canAccessCase, requireAuthorized } from '@/lib/security/auth';

export const runtime = 'nodejs';

const InspectSchema = z.object({
  liveNetwork: z.boolean().optional().default(false),
});

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  const auth = await requireAuthorized(req, {
    permission: 'website:inspect',
    requireCsrf: true,
    rateLimitMax: 20,
  });
  if (!auth.ok) return auth.response;

  let body: unknown = {};
  try {
    body = await req.json();
  } catch {
    body = {};
  }
  const parsed = InspectSchema.safeParse(body);
  const liveNetwork = parsed.success ? parsed.data.liveNetwork : false;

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

  const blacklistSet = new Set(state.blacklistedDomains.map((d) => d.toLowerCase()));
  const priorCount = state.investigations.filter(
    (item) => item.indicator.normalizedValue === inv.indicator.normalizedValue
  ).length;

  const refreshed = await orchestrateFullInvestigation({
    complaint: inv.complaint,
    indicator: inv.indicator,
    config: state.riskConfig,
    existingBlacklistedDomains: blacklistSet,
    priorComplaintCount: priorCount,
    liveNetwork,
  });

  if (refreshed.websiteAnalysis.accessStatus === 'Blocked by SSRF policy') {
    state.securityStats.ssrfBlockedCount += 1;
    recordAudit(state, {
      userId: auth.session.userId,
      username: auth.session.username,
      role: auth.session.role,
      action: 'SSRF_TARGET_BLOCKED',
      target: inv.indicator.normalizedValue,
      details: `Blocked inspection target: ${refreshed.websiteAnalysis.failureReason}`,
      severity: 'SECURITY_BLOCK',
    });
  }

  // Append new evidence observations rather than silently overwriting history (§7 of Addendum)
  const existingIds = new Set(inv.evidenceFiles.map((e) => e.sha256));
  for (const ev of refreshed.evidenceFiles) {
    if (!existingIds.has(ev.sha256)) {
      inv.evidenceFiles.unshift(ev);
    }
  }
  inv.domainIntel = refreshed.domainIntel;
  inv.websiteAnalysis = refreshed.websiteAnalysis;
  inv.paymentIntel = refreshed.paymentIntel;
  inv.threatMatches = refreshed.threatMatches;
  inv.riskAssessment = refreshed.riskAssessment;
  inv.relationships = refreshed.relationships;
  inv.agentExecutions = refreshed.agentExecutions;

  savePlatformState(state);

  recordAudit(state, {
    userId: auth.session.userId,
    username: auth.session.username,
    role: auth.session.role,
    action: 'AGENT_REINSPECTION_COMPLETED',
    target: inv.indicator.indicatorId,
    details: `Re-ran 8-agent pipeline (liveNetwork=${liveNetwork}); risk=${inv.riskAssessment.overallScore}/100.`,
    severity: 'INFO',
  });

  return NextResponse.json({ investigation: inv }, { status: 200 });
}
