import { NextRequest, NextResponse } from 'next/server';
import { getPlatformState, recordAudit, savePlatformState } from '@/lib/db/store';
import { extractIndicatorsFromText } from '@/lib/engines/extractor';
import { orchestrateFullInvestigation } from '@/lib/engines/mcpAgents';
import { buildComplaintRecord, parseNcrpFile } from '@/lib/engines/ncrpParser';
import { requireAuthorized } from '@/lib/security/auth';
import type { InvestigationBundle } from '@/lib/types';

export const runtime = 'nodejs';

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MB strict cap

export async function POST(req: NextRequest) {
  const auth = await requireAuthorized(req, {
    permission: 'complaint:ingest',
    requireCsrf: true,
    rateLimitMax: 15,
  });
  if (!auth.ok) return auth.response;

  let formData: FormData;
  try {
    formData = await req.formData();
  } catch {
    return NextResponse.json({ error: 'Expected multipart/form-data upload' }, { status: 400 });
  }

  const file = formData.get('file');
  if (!(file instanceof File)) {
    return NextResponse.json({ error: 'Missing "file" field' }, { status: 400 });
  }

  if (file.size === 0 || file.size > MAX_UPLOAD_BYTES) {
    return NextResponse.json(
      { error: `File size must be between 1 byte and ${MAX_UPLOAD_BYTES / 1024 / 1024} MB` },
      { status: 400 }
    );
  }

  const lower = file.name.toLowerCase();
  if (!lower.endsWith('.csv') && !lower.endsWith('.xlsx')) {
    return NextResponse.json(
      { error: 'Only .csv and .xlsx NCRP complaint files are permitted' },
      { status: 400 }
    );
  }

  const buffer = Buffer.from(await file.arrayBuffer());
  let parsed;
  try {
    parsed = await parseNcrpFile({ filename: file.name, buffer });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Failed to parse NCRP file' },
      { status: 422 }
    );
  }

  const state = await getPlatformState();
  const blacklistSet = new Set(state.blacklistedDomains.map((d) => d.toLowerCase()));
  const existingRefs = new Set(state.investigations.map((i) => i.complaint.ncrpReference));
  const created: InvestigationBundle[] = [];
  const duplicatesSkipped: string[] = [];

  for (const row of parsed.rows.slice(0, 15)) {
    if (existingRefs.has(row.ncrpReference)) {
      duplicatesSkipped.push(row.ncrpReference);
      continue;
    }

    const complaint = buildComplaintRecord(row, parsed.batchId);
    const indicators = extractIndicatorsFromText(
      complaint.complaintId,
      complaint.narrative,
      complaint.suspectDetails
    );
    const primaryInd = indicators.find((i) => i.type === 'URL' || i.type === 'DOMAIN') ?? indicators[0];
    if (!primaryInd) {
      parsed.validationErrors.push({
        row: row.sourceRow,
        reason: 'No extractable cyber indicator found in narrative',
      });
      continue;
    }

    const priorCount = state.investigations.filter(
      (inv) => inv.indicator.normalizedValue === primaryInd.normalizedValue
    ).length;

    const orch = await orchestrateFullInvestigation({
      complaint,
      indicator: primaryInd,
      config: state.riskConfig,
      existingBlacklistedDomains: blacklistSet,
      priorComplaintCount: priorCount,
      liveNetwork: false,
    });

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
        remarks: `Batch imported from ${file.name} (row ${row.sourceRow}).`,
        supportingRefs: orch.evidenceFiles.slice(0, 2).map((e) => e.evidenceId),
        reviewedAt: new Date().toISOString(),
      },
      notices: [],
      monitoring: null,
    };

    created.push(bundle);
    existingRefs.add(row.ncrpReference);
  }

  state.investigations = [...created, ...state.investigations];
  if (parsed.promptInjectionCount > 0) {
    state.securityStats.promptInjectionBlockedCount += parsed.promptInjectionCount;
  }
  savePlatformState(state);

  recordAudit(state, {
    userId: auth.session.userId,
    username: auth.session.username,
    role: auth.session.role,
    action: 'NCRP_BATCH_INGESTED',
    target: parsed.batchId,
    details: `File "${file.name}": ingested ${created.length}, duplicates ${duplicatesSkipped.length}, row errors ${parsed.validationErrors.length}, prompt injections quarantined ${parsed.promptInjectionCount}.`,
    severity: parsed.promptInjectionCount > 0 ? 'WARN' : 'INFO',
  });

  return NextResponse.json(
    {
      batchId: parsed.batchId,
      ingestedCount: created.length,
      duplicatesSkipped,
      validationErrors: parsed.validationErrors,
      promptInjectionCount: parsed.promptInjectionCount,
      investigations: created,
    },
    { status: 201 }
  );
}
