import { NextRequest, NextResponse } from 'next/server';
import { getPlatformState, recordAudit } from '@/lib/db/store';
import {
  generateConsolidatedCsv,
  generateConsolidatedXlsxBuffer,
  generateSelfContainedHtmlReport,
} from '@/lib/engines/reports';
import { canAccessCase, requireAuthorized } from '@/lib/security/auth';

export const runtime = 'nodejs';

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
  const format = req.nextUrl.searchParams.get('format') ?? 'html';

  if (id === 'all') {
    const scoped = state.investigations.filter((inv) =>
      canAccessCase(auth.session, inv.complaint.complaintId)
    );

    recordAudit(state, {
      userId: auth.session.userId,
      username: auth.session.username,
      role: auth.session.role,
      action: `EXPORT_CONSOLIDATED_${format.toUpperCase()}`,
      target: `${scoped.length}_CASES`,
      details: `Exported ${scoped.length} scoped investigation records as ${format.toUpperCase()}.`,
      severity: 'INFO',
    });

    if (format === 'xlsx') {
      const buf = await generateConsolidatedXlsxBuffer(scoped);
      return new NextResponse(new Uint8Array(buf), {
        status: 200,
        headers: {
          'Content-Type': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
          'Content-Disposition': 'attachment; filename="NCRP_Intelligence_Export.xlsx"',
          'X-Content-Type-Options': 'nosniff',
        },
      });
    }

    const csv = generateConsolidatedCsv(scoped);
    return new NextResponse(csv, {
      status: 200,
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': 'attachment; filename="NCRP_Intelligence_Export.csv"',
        'X-Content-Type-Options': 'nosniff',
      },
    });
  }

  const inv = state.investigations.find(
    (item) => item.indicator.indicatorId === id || item.complaint.complaintId === id
  );
  if (!inv) {
    return NextResponse.json({ error: 'Investigation not found' }, { status: 404 });
  }
  if (!canAccessCase(auth.session, inv.complaint.complaintId)) {
    return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
  }

  recordAudit(state, {
    userId: auth.session.userId,
    username: auth.session.username,
    role: auth.session.role,
    action: 'HTML_INTELLIGENCE_REPORT_EXPORTED',
    target: inv.indicator.indicatorId,
    details: `Generated self-contained offline HTML report for ${inv.complaint.ncrpReference}.`,
    severity: 'INFO',
  });

  const html = generateSelfContainedHtmlReport(inv);
  return new NextResponse(html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Disposition': `attachment; filename="Intelligence_Report_${inv.complaint.ncrpReference}.html"`,
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
