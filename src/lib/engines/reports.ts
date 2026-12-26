import JSZip from 'jszip';
import { sha256Hex } from '../security/crypto';
import { escapeHtml, sanitizeCsvCell } from '../security/sanitizer';
import type { GeneratedNoticeRecord, InvestigationBundle } from '../types';

function xmlEscape(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function buildSection79NoticeText(
  bundle: InvestigationBundle,
  officerName: string
): string {
  const { complaint, indicator, domainIntel, websiteAnalysis, paymentIntel, riskAssessment, review, evidenceFiles } =
    bundle;

  const activeFlags = riskAssessment.redFlags
    .filter((f) => f.applies)
    .map((f, i) => `  ${i + 1}. [${f.category}] ${f.label} (Evidence: ${f.evidenceRef}) — ${f.reason}`)
    .join('\n');

  const evList = evidenceFiles
    .map((e, i) => `  ${i + 1}. ${e.evidenceId} | ${e.evidenceType} | SHA-256: ${e.sha256} | Captured: ${e.captureTime}`)
    .join('\n');

  return `================================================================================
DRAFT NOTICE UNDER SECTION 79(3)(b) OF THE INFORMATION TECHNOLOGY ACT, 2000
(READ WITH INFORMATION TECHNOLOGY (INTERMEDIARY GUIDELINES AND DIGITAL MEDIA
ETHICS CODE) RULES, 2021) — [GENERATED DRAFT ONLY - SUBJECT TO AUTHORISED SIGN-OFF]
================================================================================

Template Version      : ITACT-79-3B-2026.2 (Cyber Crime Wing Approved Draft)
Draft Reference       : DRAFT-${indicator.indicatorId}-${new Date().toISOString().slice(0, 10)}
Generation Timestamp  : ${new Date().toISOString()}
NCRP Complaint Ref    : ${complaint.ncrpReference} (Internal ID: ${complaint.complaintId})
Human Verification    : ${review.decision} by ${review.reviewerName} at ${review.reviewedAt}

1. TARGET DIGITAL RESOURCE DETAILS
   - Reported URL              : ${websiteAnalysis.originalUrl}
   - Final Redirected URL      : ${websiteAnalysis.finalUrl}
   - Domain Name               : ${domainIntel.domain}
   - Resolved IP / ASN         : ${domainIntel.resolvedIps.join(', ') || 'Unavailable'} (${domainIntel.asn} / ${domainIntel.hostingOrg})
   - Registrar                 : ${domainIntel.registrar}
   - Verified Classification   : ${review.verifiedCategory}

2. SUMMARY OF SUSPECTED UNLAWFUL ACTIVITY
   Pursuant to cybercrime complaint ${complaint.ncrpReference} dated ${complaint.reportedDate}
   (Reported Category: ${complaint.categoryReported}), passive digital intelligence inspection
   and officer verification indicate that the above-referenced resource is operating as a
   "${review.verifiedCategory}".

   Observed Payment Mechanisms : ${paymentIntel.paymentModes.join(', ') || 'None publicly visible'}
   Observed Payment IDs        : ${paymentIntel.upiIds.join(', ') || 'None'}

3. VERIFIED RED FLAGS & TECHNICAL BASIS
${activeFlags || '  - Verified based on officer review remarks.'}

   Deterministic Weighted Risk Score : ${riskAssessment.overallScore}/100 (${riskAssessment.riskLevel})
   (Note: Weighted indicator score only; final determination verified by human officer.)

4. OFFICER REVIEW REMARKS
   ${review.remarks || 'Verified by Cyber Patrolling Officer.'}

5. PRESERVED DIGITAL EVIDENCE & INTEGRITY MANIFEST
${evList}

6. STATUTORY INTIMATION (DRAFT)
   You are hereby notified as an intermediary / hosting provider / registrar under Section
   79(3)(b) of the Information Technology Act, 2000 that the specified URL/domain is linked
   to unlawful cyber-fraud activity. Upon authorised legal issuance, you are required to
   disable access to the unlawful resource expeditiously without tampering with underlying
   logs or evidence.

Prepared By           : ${officerName}
Status                : DRAFT ONLY — REQUIRES AUTHORISED LEGAL / NODAL OFFICER SIGNATURE
================================================================================`;
}

export function createNoticeRecord(
  bundle: InvestigationBundle,
  officerName: string
): GeneratedNoticeRecord {
  const noticeText = buildSection79NoticeText(bundle, officerName);
  return {
    noticeId: `NTC-${sha256Hex(`${bundle.indicator.indicatorId}:${Date.now()}`).slice(0, 8).toUpperCase()}`,
    indicatorId: bundle.indicator.indicatorId,
    reviewId: bundle.review.reviewId,
    templateVersion: 'ITACT-79-3B-2026.2',
    targetUrl: bundle.websiteAnalysis.finalUrl,
    domain: bundle.domainIntel.domain,
    verifiedCategory: bundle.review.verifiedCategory,
    sha256: sha256Hex(noticeText),
    generatedBy: officerName,
    generatedAt: new Date().toISOString(),
    status: 'DRAFT_ONLY',
    noticeText,
  };
}

/**
 * Generates a valid Office Open XML (.docx) document from notice text.
 */
export async function generateNoticeDocxBuffer(title: string, bodyText: string): Promise<Buffer> {
  const zip = new JSZip();

  zip.file(
    '[Content_Types].xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>`
  );

  zip.file(
    '_rels/.rels',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`
  );

  const lines = [title, '', ...bodyText.split('\n')];
  const paragraphs = lines
    .map((line) => {
      const isHeading = line.startsWith('DRAFT NOTICE') || /^\d+\.\s+[A-Z]/.test(line);
      return `<w:p><w:r>${isHeading ? '<w:rPr><w:b/></w:rPr>' : ''}<w:t xml:space="preserve">${xmlEscape(line)}</w:t></w:r></w:p>`;
    })
    .join('');

  zip.file(
    'word/document.xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>${paragraphs}<w:sectPr/></w:body>
</w:document>`
  );

  return zip.generateAsync({ type: 'nodebuffer' });
}

/**
 * Generates Consolidated CSV export with CWE-1236 formula-injection sanitization.
 */
export function generateConsolidatedCsv(bundles: InvestigationBundle[]): string {
  const headers = [
    'Complaint ID',
    'NCRP Reference',
    'URL',
    'Final URL',
    'Domain',
    'AI Recommended Type',
    'Verified Category',
    'Blacklist Status',
    'Blacklist Source',
    'Domain Age (Days)',
    'Hosting / IP / ASN',
    'Payment Modes',
    'Payment Gateway',
    'Anonymous Transfer',
    'Suspicious Payment',
    'Payment Red Flags',
    'Website Red Flags',
    'Red-Flag Score (%)',
    'Risk Level',
    'AI Confidence',
    'Evidence Available',
    'Human Verification',
    'Reviewer Remarks',
    'Action Recommended',
    'Capture Timestamp',
  ];

  const rows = bundles.map((b) => {
    const payFlags = b.riskAssessment.redFlags.filter((f) => f.category === 'Payment' && f.applies).length;
    const webFlags = b.riskAssessment.redFlags.filter((f) => f.category !== 'Payment' && f.applies).length;
    const primaryThreat = b.threatMatches[0];
    return [
      b.complaint.complaintId,
      b.complaint.ncrpReference,
      b.websiteAnalysis.originalUrl,
      b.websiteAnalysis.finalUrl,
      b.domainIntel.domain,
      b.riskAssessment.recommendedCategory,
      b.review.verifiedCategory,
      primaryThreat?.matchStatus ?? 'Unknown',
      primaryThreat?.source ?? 'N/A',
      b.domainIntel.domainAgeDays ?? 'Unavailable',
      `${b.domainIntel.resolvedIps.join(';')} | ${b.domainIntel.asn} | ${b.domainIntel.hostingOrg}`,
      b.paymentIntel.paymentModes.join('; ') || 'None',
      b.paymentIntel.paymentGateway ?? 'Not Identified',
      b.paymentIntel.anonymousPaymentIndicator ? 'Yes' : 'No',
      b.paymentIntel.suspiciousPaymentIndicator ? 'Yes' : 'No',
      payFlags,
      webFlags,
      b.riskAssessment.overallScore,
      b.riskAssessment.riskLevel,
      b.riskAssessment.aiConfidence,
      b.evidenceFiles.length > 0 ? 'Yes' : 'No',
      b.review.decision,
      b.review.remarks,
      b.riskAssessment.recommendedAction,
      b.websiteAnalysis.capturedAt,
    ]
      .map(sanitizeCsvCell)
      .join(',');
  });

  return [headers.map(sanitizeCsvCell).join(','), ...rows].join('\r\n');
}

/**
 * Generates a valid XLSX workbook using JSZip for consolidated intelligence export.
 */
export async function generateConsolidatedXlsxBuffer(bundles: InvestigationBundle[]): Promise<Buffer> {
  const csv = generateConsolidatedCsv(bundles);
  const lines = csv.split('\r\n').map((l) => {
    // Simple split preserving our generated format
    const cells: string[] = [];
    let cur = '';
    let inQ = false;
    for (let i = 0; i < l.length; i++) {
      const ch = l[i];
      if (inQ) {
        if (ch === '"' && l[i + 1] === '"') {
          cur += '"';
          i++;
        } else if (ch === '"') {
          inQ = false;
        } else cur += ch;
      } else if (ch === '"') inQ = true;
      else if (ch === ',') {
        cells.push(cur);
        cur = '';
      } else cur += ch;
    }
    cells.push(cur);
    return cells;
  });

  const colLetter = (idx: number) => {
    let s = '';
    let n = idx + 1;
    while (n > 0) {
      const r = (n - 1) % 26;
      s = String.fromCharCode(65 + r) + s;
      n = Math.floor((n - 1) / 26);
    }
    return s;
  };

  const sheetRows = lines
    .map((row, rIdx) => {
      const cellsXml = row
        .map(
          (val, cIdx) =>
            `<c r="${colLetter(cIdx)}${rIdx + 1}" t="inlineStr"><is><t>${xmlEscape(val)}</t></is></c>`
        )
        .join('');
      return `<row r="${rIdx + 1}">${cellsXml}</row>`;
    })
    .join('');

  const zip = new JSZip();
  zip.file(
    '[Content_Types].xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>`
  );
  zip.file(
    '_rels/.rels',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`
  );
  zip.file(
    'xl/workbook.xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="NCRP Intelligence" sheetId="1" r:id="rId1"/></sheets>
</workbook>`
  );
  zip.file(
    'xl/_rels/workbook.xml.rels',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>`
  );
  zip.file(
    'xl/worksheets/sheet1.xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>${sheetRows}</sheetData>
</worksheet>`
  );

  return zip.generateAsync({ type: 'nodebuffer' });
}

/**
 * Generates Self-Contained Interactive HTML Intelligence Report (Addendum §4-6).
 * Zero external CDNs or remote assets — fully usable offline with no data leakage.
 */
export function generateSelfContainedHtmlReport(bundle: InvestigationBundle): string {
  const {
    complaint,
    indicator,
    domainIntel,
    websiteAnalysis,
    paymentIntel,
    threatMatches,
    riskAssessment,
    relationships,
    evidenceFiles,
    review,
    agentExecutions,
  } = bundle;

  const activeFlags = riskAssessment.redFlags.filter((f) => f.applies);
  const compBars = [
    { label: 'Domain & Infra (D, 20%)', val: riskAssessment.componentScores.D },
    { label: 'Website Content (W, 25%)', val: riskAssessment.componentScores.W },
    { label: 'Payment Signals (P, 25%)', val: riskAssessment.componentScores.P },
    { label: 'Threat Intel (T, 20%)', val: riskAssessment.componentScores.T },
    { label: 'Correlation (H, 10%)', val: riskAssessment.componentScores.H },
  ];

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;" />
  <title>Cyber Intelligence Profile — ${escapeHtml(complaint.ncrpReference)}</title>
  <style>
    :root { color-scheme: light; --bg: #f2f4f8; --card: #ffffff; --border: #d5dce6; --text: #0f172a; --muted: #475569; --navy: #0e2240; --gold: #c99a3b; --red: #b91c1c; --amber: #b45309; --green: #15803d; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; padding: 24px; }
    .container { max-width: 1120px; margin: 0 auto; }
    .header { display: grid; grid-template-columns: 1.5fr 1fr; gap: 16px; background: var(--navy); color: #f8fafc; border-bottom: 3px solid var(--gold); border-radius: 6px; padding: 20px; margin-bottom: 16px; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 4px; font-size: 11px; font-weight: 700; background: rgba(201,154,59,0.18); color: #e5c16c; border: 1px solid rgba(201,154,59,0.45); letter-spacing: 0.04em; }
    .nav { display: flex; flex-wrap: wrap; gap: 4px; margin-bottom: 16px; border-bottom: 1px solid var(--border); background: #fff; padding: 0 8px; border-radius: 6px 6px 0 0; }
    .nav button { background: transparent; color: var(--muted); border: none; border-bottom: 2px solid transparent; padding: 10px 14px; cursor: pointer; font-weight: 600; font-size: 13px; }
    .nav button[aria-selected="true"] { border-bottom-color: var(--gold); color: var(--navy); background: #f8fafc; }
    .panel { background: var(--card); border: 1px solid var(--border); border-radius: 6px; padding: 20px; margin-bottom: 16px; }
    .panel[hidden] { display: none; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; background: #f8fafc; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #eef2f7; padding: 2px 6px; border-radius: 4px; color: var(--navy); word-break: break-all; }
    .bar-track { height: 10px; background: #eef2f7; border: 1px solid var(--border); border-radius: 4px; overflow: hidden; margin-top: 6px; }
    .bar-fill { height: 100%; background: var(--navy); }
    .notice { font-size: 12px; color: #92400e; background: #fffbeb; border: 1px solid #fcd34d; border-left: 4px solid #b45309; padding: 10px 12px; border-radius: 4px; margin-top: 12px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <span class="badge">CYBER CRIME WING · OFFLINE INTELLIGENCE PROFILE</span>
        <h1 style="margin: 10px 0 6px; font-size: 22px;">Case: ${escapeHtml(complaint.ncrpReference)} (${escapeHtml(complaint.complaintId)})</h1>
        <p style="margin: 0; color: #cbd5e1;">Domain / Target: <code style="background:rgba(255,255,255,0.12);color:#e5c16c;">${escapeHtml(domainIntel.domain)}</code> · Indicator: <code style="background:rgba(255,255,255,0.12);color:#e5c16c;">${escapeHtml(indicator.indicatorId)}</code></p>
        <p style="margin: 6px 0 0; font-size: 12px; color: #94a3b8;">Generated: ${escapeHtml(new Date().toISOString())} · Rule Engine: ${escapeHtml(riskAssessment.ruleVersion)}</p>
      </div>
      <div style="text-align: right;">
        <div style="font-size: 12px; color: #cbd5e1;">INVESTIGATION STATUS</div>
        <div style="font-size: 16px; font-weight: 700; margin: 4px 0;">${escapeHtml(review.decision)}</div>
        <div style="font-size: 28px; font-weight: 800; color: ${riskAssessment.overallScore >= 75 ? '#fca5a5' : riskAssessment.overallScore >= 50 ? '#fcd34d' : '#86efac'};">
          ${escapeHtml(riskAssessment.overallScore)}/100 (${escapeHtml(riskAssessment.riskLevel)})
        </div>
        <div style="font-size: 12px; color: #cbd5e1;">Active Red Flags: ${activeFlags.length} · Evidence Items: ${evidenceFiles.length}</div>
      </div>
    </div>

    <div class="nav" role="tablist">
      <button role="tab" aria-selected="true" onclick="showTab('overview', this)">Overview &amp; Risk</button>
      <button role="tab" aria-selected="false" onclick="showTab('domain', this)">Domain &amp; Website</button>
      <button role="tab" aria-selected="false" onclick="showTab('payments', this)">Payment &amp; Threat Intel</button>
      <button role="tab" aria-selected="false" onclick="showTab('graph', this)">Relationship Graph</button>
      <button role="tab" aria-selected="false" onclick="showTab('evidence', this)">Evidence &amp; Agents</button>
      <button role="tab" aria-selected="false" onclick="showTab('review', this)">Human Review</button>
    </div>

    <section id="tab-overview" class="panel">
      <h2>Executive Summary &amp; Deterministic Risk Breakdown</h2>
      <p>${escapeHtml(riskAssessment.aiExplanation)}</p>
      <div class="notice">Weighted red-flag score only — not a probability of fraud. AI recommendations require Cyber Patrolling Officer confirmation.</div>
      <div class="grid-2" style="margin-top: 16px;">
        <div>
          <h3>Component Scores</h3>
          ${compBars
            .map(
              (c) => `<div style="margin-bottom: 12px;">
                <div style="display:flex;justify-content:space-between;font-size:13px;"><span>${escapeHtml(c.label)}</span><strong>${escapeHtml(c.val)}/100</strong></div>
                <div class="bar-track"><div class="bar-fill" style="width:${Math.min(100, c.val)}%"></div></div>
              </div>`
            )
            .join('')}
        </div>
        <div>
          <h3>Complaint Narrative &amp; Extracted Span</h3>
          <p style="font-size:13px;background:#f8fafc;padding:12px;border-radius:6px;border:1px solid var(--border);">${escapeHtml(complaint.narrative)}</p>
          <p style="font-size:12px;color:var(--muted);">Extracted <code>${escapeHtml(indicator.type)}</code>: <code>${escapeHtml(indicator.normalizedValue)}</code> (offsets ${indicator.startOffset}–${indicator.endOffset})</p>
        </div>
      </div>
      <h3 style="margin-top:16px;">Triggered Red Flags (${activeFlags.length})</h3>
      <table>
        <thead><tr><th>Category</th><th>Criterion</th><th>Weight</th><th>Evidence Ref</th><th>Reason</th></tr></thead>
        <tbody>
          ${activeFlags.map((f) => `<tr><td>${escapeHtml(f.category)}</td><td>${escapeHtml(f.label)}</td><td>+${f.weight}</td><td><code>${escapeHtml(f.evidenceRef)}</code></td><td>${escapeHtml(f.reason)}</td></tr>`).join('')}
        </tbody>
      </table>
    </section>

    <section id="tab-domain" class="panel" hidden>
      <h2>Domain &amp; Website Inspection</h2>
      <div class="grid-2">
        <table>
          <tr><th>Domain</th><td><code>${escapeHtml(domainIntel.domain)}</code></td></tr>
          <tr><th>Registrar</th><td>${escapeHtml(domainIntel.registrar)}</td></tr>
          <tr><th>Age / Created</th><td>${domainIntel.domainAgeDays ?? 'Unavailable'} days (${escapeHtml(domainIntel.creationDate ?? 'N/A')})</td></tr>
          <tr><th>Resolved IPs</th><td><code>${escapeHtml(domainIntel.resolvedIps.join(', '))}</code></td></tr>
          <tr><th>ASN / Hosting</th><td>${escapeHtml(domainIntel.asn)} · ${escapeHtml(domainIntel.hostingOrg)}</td></tr>
          <tr><th>SSL Issuer</th><td>${escapeHtml(domainIntel.sslIssuer ?? 'Unavailable')}</td></tr>
        </table>
        <table>
          <tr><th>Original URL</th><td><code>${escapeHtml(websiteAnalysis.originalUrl)}</code></td></tr>
          <tr><th>Final URL</th><td><code>${escapeHtml(websiteAnalysis.finalUrl)}</code></td></tr>
          <tr><th>HTTP Status</th><td>${escapeHtml(websiteAnalysis.httpStatus ?? 'N/A')} (${escapeHtml(websiteAnalysis.accessStatus)})</td></tr>
          <tr><th>Page Title</th><td>${escapeHtml(websiteAnalysis.pageTitle)}</td></tr>
          <tr><th>SSRF Validated</th><td>${websiteAnalysis.ssrfValidated ? 'PASS (Blocked private/metadata ranges)' : 'BLOCKED'}</td></tr>
          <tr><th>Capture SHA-256</th><td><code>${escapeHtml(websiteAnalysis.screenshotHash)}</code></td></tr>
        </table>
      </div>
    </section>

    <section id="tab-payments" class="panel" hidden>
      <h2>Payment &amp; Threat Intelligence</h2>
      <p><strong>Payment Modes:</strong> ${escapeHtml(paymentIntel.paymentModes.join(', ') || 'None detected')} · <strong>Payment Score (P):</strong> ${paymentIntel.paymentScore}/100</p>
      <p><strong>UPI Identifiers:</strong> <code>${escapeHtml(paymentIntel.upiIds.join(', ') || 'None')}</code> · <strong>Gateway:</strong> ${escapeHtml(paymentIntel.paymentGateway ?? 'Not Identified')}</p>
      <table>
        <thead><tr><th>Feed Source</th><th>Match Status</th><th>Basis</th><th>Confidence</th></tr></thead>
        <tbody>
          ${threatMatches.map((t) => `<tr><td>${escapeHtml(t.source)}</td><td><strong>${escapeHtml(t.matchStatus)}</strong></td><td>${escapeHtml(t.matchBasis)}</td><td>${Math.round(t.confidence * 100)}%</td></tr>`).join('')}
        </tbody>
      </table>
    </section>

    <section id="tab-graph" class="panel" hidden>
      <h2>Infrastructure Relationship Graph</h2>
      <p class="notice">Technical co-occurrence (shared IP, ASN, certificate, or nameserver) is an investigative lead and not standalone proof of common ownership.</p>
      <table>
        <thead><tr><th>Source</th><th>Relationship</th><th>Target</th><th>Evidence Ref</th></tr></thead>
        <tbody>
          ${relationships.map((r) => `<tr><td>${escapeHtml(r.sourceType)}: <code>${escapeHtml(r.sourceLabel)}</code></td><td>${escapeHtml(r.relationshipType)}</td><td>${escapeHtml(r.targetType)}: <code>${escapeHtml(r.targetLabel)}</code></td><td><code>${escapeHtml(r.evidenceRef)}</code></td></tr>`).join('')}
        </tbody>
      </table>
    </section>

    <section id="tab-evidence" class="panel" hidden>
      <h2>Evidence Register &amp; Agent Execution History</h2>
      <table>
        <thead><tr><th>Evidence ID</th><th>Type</th><th>SHA-256 Hash</th><th>Capture Time</th><th>Status</th></tr></thead>
        <tbody>
          ${evidenceFiles.map((e) => `<tr><td><code>${escapeHtml(e.evidenceId)}</code></td><td>${escapeHtml(e.evidenceType)}</td><td><code>${escapeHtml(e.sha256)}</code></td><td>${escapeHtml(e.captureTime)}</td><td>${escapeHtml(e.verifiedStatus)}</td></tr>`).join('')}
        </tbody>
      </table>
      <h3 style="margin-top:16px;">Agent Execution Trace</h3>
      <table>
        <thead><tr><th>Agent</th><th>Status</th><th>Tools</th><th>Duration</th><th>Summary</th></tr></thead>
        <tbody>
          ${agentExecutions.map((a) => `<tr><td><code>${escapeHtml(a.agentName)}</code></td><td>${escapeHtml(a.status)}</td><td>${escapeHtml(a.toolCalls.join(', '))}</td><td>${a.durationMs} ms</td><td>${escapeHtml(a.summary)}</td></tr>`).join('')}
        </tbody>
      </table>
    </section>

    <section id="tab-review" class="panel" hidden>
      <h2>Human Verification Record</h2>
      <table>
        <tr><th>Decision</th><td><strong>${escapeHtml(review.decision)}</strong></td></tr>
        <tr><th>Reviewer</th><td>${escapeHtml(review.reviewerName)} (${escapeHtml(review.reviewerId)})</td></tr>
        <tr><th>AI Recommendation</th><td>${escapeHtml(review.aiRecommendedCategory)}</td></tr>
        <tr><th>Verified Category</th><td>${escapeHtml(review.verifiedCategory)}</td></tr>
        <tr><th>Remarks</th><td>${escapeHtml(review.remarks)}</td></tr>
        <tr><th>Timestamp</th><td>${escapeHtml(review.reviewedAt)}</td></tr>
      </table>
    </section>
  </div>
  <script>
    function showTab(name, btn) {
      document.querySelectorAll('.panel').forEach((p) => p.hidden = true);
      document.getElementById('tab-' + name).hidden = false;
      document.querySelectorAll('.nav button').forEach((b) => b.setAttribute('aria-selected', 'false'));
      btn.setAttribute('aria-selected', 'true');
    }
  </script>
</body>
</html>`;
}
