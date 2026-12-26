import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getPlatformState, recordAudit, savePlatformState } from '@/lib/db/store';
import { computeDeterministicRisk } from '@/lib/engines/riskEngine';
import { requireAuthorized } from '@/lib/security/auth';
import { sanitizeUntrustedText } from '@/lib/security/sanitizer';

export const runtime = 'nodejs';

const UpdateRulesSchema = z.object({
  componentWeights: z.object({
    D: z.number().min(0).max(1),
    W: z.number().min(0).max(1),
    P: z.number().min(0).max(1),
    T: z.number().min(0).max(1),
    H: z.number().min(0).max(1),
  }),
  rules: z.array(
    z.object({
      id: z.string().min(2).max(64),
      category: z.enum(['Domain', 'Content', 'Payment', 'Correlation']),
      label: z.string().min(3).max(200),
      weight: z.number().int().min(1).max(100),
      enabled: z.boolean(),
    })
  ),
  newBlacklistDomain: z.string().trim().max(120).optional(),
  newCustomCategory: z.string().trim().max(100).optional(),
});

export async function GET(req: NextRequest) {
  const auth = await requireAuthorized(req, { permission: 'complaint:read', requireCsrf: false });
  if (!auth.ok) return auth.response;

  const state = await getPlatformState();
  return NextResponse.json({
    riskConfig: state.riskConfig,
    blacklistedDomains: state.blacklistedDomains,
  });
}

export async function PUT(req: NextRequest) {
  const auth = await requireAuthorized(req, {
    permission: 'rules:configure',
    requireCsrf: true,
    rateLimitMax: 15,
  });
  if (!auth.ok) return auth.response;

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON payload' }, { status: 400 });
  }

  const parsed = UpdateRulesSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Validation failed', issues: parsed.error.issues }, { status: 400 });
  }

  const cw = parsed.data.componentWeights;
  const total = Number((cw.D + cw.W + cw.P + cw.T + cw.H).toFixed(2));
  if (Math.abs(total - 1) > 0.02) {
    return NextResponse.json(
      { error: `Component weights must sum to 1.00 (got ${total})` },
      { status: 400 }
    );
  }

  const state = await getPlatformState();
  const nextVersion = `v2.${state.auditLogs.length + 5}-cyber-wing`;

  state.riskConfig = {
    ...state.riskConfig,
    version: nextVersion,
    updatedAt: new Date().toISOString(),
    updatedBy: auth.session.username,
    componentWeights: cw,
    rules: parsed.data.rules.map((r) => ({
      ...r,
      label: sanitizeUntrustedText(r.label, 200).cleanText,
    })),
    customCategories: parsed.data.newCustomCategory
      ? Array.from(
          new Set([
            ...state.riskConfig.customCategories,
            sanitizeUntrustedText(parsed.data.newCustomCategory, 100).cleanText,
          ])
        )
      : state.riskConfig.customCategories,
  };

  if (parsed.data.newBlacklistDomain) {
    const cleanDom = sanitizeUntrustedText(parsed.data.newBlacklistDomain, 120)
      .cleanText.toLowerCase()
      .replace(/^https?:\/\//, '')
      .split('/')[0];
    if (cleanDom && !state.blacklistedDomains.includes(cleanDom)) {
      state.blacklistedDomains.push(cleanDom);
    }
  }

  // Recompute deterministic risk scores using updated versioned rule set
  for (const inv of state.investigations) {
    inv.riskAssessment = computeDeterministicRisk({
      indicator: inv.indicator,
      domainIntel: inv.domainIntel,
      websiteAnalysis: inv.websiteAnalysis,
      paymentIntel: inv.paymentIntel,
      threatMatches: inv.threatMatches,
      correlationCount: inv.relationships.length,
      config: state.riskConfig,
    });
  }

  savePlatformState(state);

  recordAudit(state, {
    userId: auth.session.userId,
    username: auth.session.username,
    role: auth.session.role,
    action: 'RISK_RULES_UPDATED',
    target: nextVersion,
    details: `Updated deterministic weights (D=${cw.D}, W=${cw.W}, P=${cw.P}, T=${cw.T}, H=${cw.H}) and recalculated ${state.investigations.length} investigations.`,
    severity: 'INFO',
  });

  return NextResponse.json({
    riskConfig: state.riskConfig,
    blacklistedDomains: state.blacklistedDomains,
  });
}
