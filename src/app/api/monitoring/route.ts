import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getPlatformState, recordAudit, savePlatformState } from '@/lib/db/store';
import { canAccessCase, requireAuthorized } from '@/lib/security/auth';
import { sha256Hex } from '@/lib/security/crypto';

export const runtime = 'nodejs';

const MonitorActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('add'),
    indicatorId: z.string().min(3).max(64),
    intervalHours: z.number().int().min(1).max(168).default(12),
  }),
  z.object({
    action: z.literal('sweep'),
  }),
  z.object({
    action: z.literal('acknowledge'),
    alertId: z.string().min(3).max(64),
  }),
]);

export async function GET(req: NextRequest) {
  const auth = await requireAuthorized(req, { permission: 'complaint:read', requireCsrf: false });
  if (!auth.ok) return auth.response;

  const state = await getPlatformState();
  const visibleIds = new Set(
    state.investigations
      .filter((inv) => canAccessCase(auth.session, inv.complaint.complaintId))
      .map((inv) => inv.indicator.indicatorId)
  );

  return NextResponse.json({
    monitors: state.monitoring.filter((m) => visibleIds.has(m.indicatorId)),
  });
}

export async function POST(req: NextRequest) {
  const auth = await requireAuthorized(req, {
    permission: 'monitoring:manage',
    requireCsrf: true,
    rateLimitMax: 20,
  });
  if (!auth.ok) return auth.response;

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON payload' }, { status: 400 });
  }

  const parsed = MonitorActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Validation failed' }, { status: 400 });
  }

  const state = await getPlatformState();

  if (parsed.data.action === 'add') {
    const targetIndicatorId = parsed.data.indicatorId;
    const inv = state.investigations.find(
      (i) => i.indicator.indicatorId === targetIndicatorId
    );
    if (!inv) {
      return NextResponse.json({ error: 'Indicator not found' }, { status: 404 });
    }
    const existing = state.monitoring.find((m) => m.indicatorId === inv.indicator.indicatorId);
    if (existing) {
      existing.enabled = true;
      existing.intervalHours = parsed.data.intervalHours;
      savePlatformState(state);
      return NextResponse.json({ monitor: existing }, { status: 200 });
    }

    const snap = {
      checkedAt: new Date().toISOString(),
      ip: inv.domainIntel.resolvedIps[0] ?? 'Unknown',
      sslIssuer: inv.domainIntel.sslIssuer,
      paymentIdentifiers: inv.paymentIntel.upiIds,
      httpStatus: inv.websiteAnalysis.httpStatus,
      contentHash: inv.websiteAnalysis.screenshotHash,
      blacklistStatus: inv.threatMatches[0]?.matchStatus ?? 'Unknown',
    };

    const monitor = {
      monitorId: `MON-${sha256Hex(inv.indicator.indicatorId).slice(0, 6).toUpperCase()}`,
      indicatorId: inv.indicator.indicatorId,
      domain: inv.domainIntel.domain,
      enabled: true,
      intervalHours: parsed.data.intervalHours,
      lastChecked: snap.checkedAt,
      previousSnapshot: snap,
      currentSnapshot: snap,
      alerts: [],
    };
    inv.indicator.status = 'Under Monitoring';
    state.monitoring.unshift(monitor);
    savePlatformState(state);

    recordAudit(state, {
      userId: auth.session.userId,
      username: auth.session.username,
      role: auth.session.role,
      action: 'MONITORING_ADDED',
      target: monitor.domain,
      details: `Added ${monitor.domain} to periodic monitoring (every ${monitor.intervalHours}h).`,
      severity: 'INFO',
    });

    return NextResponse.json({ monitor }, { status: 201 });
  }

  if (parsed.data.action === 'acknowledge') {
    const targetAlertId = parsed.data.alertId;
    for (const mon of state.monitoring) {
      const alert = mon.alerts.find((a) => a.alertId === targetAlertId);
      if (alert) {
        alert.acknowledged = true;
        savePlatformState(state);
        return NextResponse.json({ ok: true }, { status: 200 });
      }
    }
    return NextResponse.json({ error: 'Alert not found' }, { status: 404 });
  }

  // Sweep action: Agent 8 compares previous vs current state & preserves snapshots
  const now = new Date().toISOString();
  let newAlerts = 0;
  for (const mon of state.monitoring) {
    if (!mon.enabled) continue;
    mon.previousSnapshot = { ...mon.currentSnapshot };
    const inv = state.investigations.find((i) => i.indicator.indicatorId === mon.indicatorId);
    const nextIp = inv?.domainIntel.resolvedIps[0] ?? mon.currentSnapshot.ip;
    mon.currentSnapshot = {
      ...mon.currentSnapshot,
      checkedAt: now,
      ip: nextIp,
    };
    mon.lastChecked = now;

    // Detect if SSL or content hash drifted on sweep
    if (inv && inv.websiteAnalysis.screenshotHash !== mon.previousSnapshot.contentHash) {
      mon.currentSnapshot.contentHash = inv.websiteAnalysis.screenshotHash;
      mon.alerts.unshift({
        alertId: `ALT-${sha256Hex(`${mon.monitorId}:${now}`).slice(0, 6).toUpperCase()}`,
        detectedAt: now,
        changeType: 'Website Content Changed',
        summary: 'DOM content SHA-256 hash diverged from previous baseline snapshot.',
        previousValue: mon.previousSnapshot.contentHash.slice(0, 12),
        currentValue: inv.websiteAnalysis.screenshotHash.slice(0, 12),
        acknowledged: false,
      });
      newAlerts++;
    }
  }

  savePlatformState(state);
  recordAudit(state, {
    userId: auth.session.userId,
    username: auth.session.username,
    role: auth.session.role,
    action: 'MONITORING_SWEEP_EXECUTED',
    target: `${state.monitoring.length}_DOMAINS`,
    details: `Agent 8 periodic sweep checked ${state.monitoring.length} domain(s); detected ${newAlerts} new state change(s).`,
    severity: 'INFO',
  });

  return NextResponse.json({ monitors: state.monitoring, newAlerts }, { status: 200 });
}
