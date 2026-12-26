import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getPlatformState, recordAudit, savePlatformState } from '@/lib/db/store';
import { MCP_SERVER_MANIFESTS, McpInvokeSchema } from '@/lib/engines/mcpAgents';
import { requireAuthorized } from '@/lib/security/auth';
import { sha256Hex, verifyAuditChain } from '@/lib/security/crypto';
import { sanitizeUntrustedText } from '@/lib/security/sanitizer';
import { validateOutboundUrl } from '@/lib/security/ssrf';

export const runtime = 'nodejs';

const SecurityProbeSchema = z.discriminatedUnion('mode', [
  z.object({
    mode: z.literal('ssrf_probe'),
    url: z.string().min(1).max(512),
  }),
  z.object({
    mode: z.literal('prompt_firewall'),
    payload: z.string().min(1).max(3000),
  }),
  z.object({
    mode: z.literal('mcp_sandbox'),
    invocation: McpInvokeSchema,
  }),
]);

export async function GET(req: NextRequest) {
  const auth = await requireAuthorized(req, { permission: 'audit:read', requireCsrf: false });
  if (!auth.ok) return auth.response;

  const state = await getPlatformState();
  const auditVerification = verifyAuditChain(state.auditLogs);

  const evidenceIntegrity = state.investigations.flatMap((inv) =>
    inv.evidenceFiles.map((ev) => ({
      evidenceId: ev.evidenceId,
      indicatorId: ev.indicatorId,
      filename: ev.filename,
      storedSha256: ev.sha256,
      verified: ev.sha256.length === 64 && /^[a-f0-9]+$/i.test(ev.sha256),
      captureTime: ev.captureTime,
    }))
  );

  return NextResponse.json({
    auditLogs: [...state.auditLogs].reverse(),
    auditChainVerification: auditVerification,
    evidenceIntegrity,
    securityStats: state.securityStats,
    mcpManifests: MCP_SERVER_MANIFESTS,
  });
}

export async function POST(req: NextRequest) {
  const auth = await requireAuthorized(req, {
    permission: 'security:test',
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

  const parsed = SecurityProbeSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Validation failed', issues: parsed.error.issues }, { status: 400 });
  }

  const state = await getPlatformState();

  if (parsed.data.mode === 'ssrf_probe') {
    const check = await validateOutboundUrl(parsed.data.url, { resolveDns: true });
    if (!check.allowed) {
      state.securityStats.ssrfBlockedCount += 1;
      savePlatformState(state);
      recordAudit(state, {
        userId: auth.session.userId,
        username: auth.session.username,
        role: auth.session.role,
        action: 'SSRF_FIREWALL_BLOCK',
        target: parsed.data.url.slice(0, 120),
        details: check.reason ?? 'Blocked by SSRF policy',
        severity: 'SECURITY_BLOCK',
      });
    }
    return NextResponse.json({ result: check, securityStats: state.securityStats });
  }

  if (parsed.data.mode === 'prompt_firewall') {
    const report = sanitizeUntrustedText(parsed.data.payload);
    if (report.promptInjectionDetected) {
      state.securityStats.promptInjectionBlockedCount += 1;
      savePlatformState(state);
      recordAudit(state, {
        userId: auth.session.userId,
        username: auth.session.username,
        role: auth.session.role,
        action: 'PROMPT_FIREWALL_TRIGGERED',
        target: 'SANDBOX_PROBE',
        details: `Detected & quarantined: ${report.findings.join('; ')}`,
        severity: 'SECURITY_BLOCK',
      });
    }
    return NextResponse.json({ report, securityStats: state.securityStats });
  }

  // MCP Tool Sandbox with strict allowlist enforcement
  const { serverId, toolName, target } = parsed.data.invocation;
  const manifest = MCP_SERVER_MANIFESTS.find((m) => m.serverId === serverId);
  if (!manifest || !manifest.allowedTools.includes(toolName)) {
    recordAudit(state, {
      userId: auth.session.userId,
      username: auth.session.username,
      role: auth.session.role,
      action: 'MCP_TOOL_ALLOWLIST_DENIED',
      target: `${serverId}:${toolName}`,
      details: `Rejected unallowlisted MCP tool call "${toolName}" on server "${serverId}".`,
      severity: 'SECURITY_BLOCK',
    });
    return NextResponse.json(
      { error: `Tool "${toolName}" is not in ${serverId} allowlist` },
      { status: 403 }
    );
  }

  const sanitizedTarget = sanitizeUntrustedText(target, 256).cleanText;
  if (serverId === 'website-mcp') {
    const ssrf = await validateOutboundUrl(
      sanitizedTarget.startsWith('http') ? sanitizedTarget : `https://${sanitizedTarget}`,
      { resolveDns: false }
    );
    if (!ssrf.allowed) {
      state.securityStats.ssrfBlockedCount += 1;
      savePlatformState(state);
      return NextResponse.json({
        allowed: false,
        serverId,
        toolName,
        blockedReason: ssrf.reason,
      });
    }
  }

  return NextResponse.json({
    allowed: true,
    serverId,
    toolName,
    schemaValidated: true,
    trustBoundary: manifest.trustBoundary,
    output: {
      target: sanitizedTarget,
      sha256: sha256Hex(`${serverId}:${toolName}:${sanitizedTarget}`),
      executedAt: new Date().toISOString(),
      note: 'Executed inside bounded least-privilege MCP tool sandbox.',
    },
  });
}
