'use client';

import React, { useState } from 'react';
import { jsPDF } from 'jspdf';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCode2,
  FileText,
  Globe,
  Lock,
  RefreshCw,
  ShieldCheck,
  CreditCard,
  Activity,
  Scale,
} from 'lucide-react';
import type {
  HumanDecision,
  InvestigationBundle,
  UserRole,
  WebsiteCategory,
} from '@/lib/types';
import InfrastructureGraph from './InfrastructureGraph';

interface InvestigationDetailProps {
  investigation: InvestigationBundle;
  allInvestigations: InvestigationBundle[];
  userRole: UserRole;
  csrfToken: string;
  onUpdated: (updated: InvestigationBundle, message: string) => void;
  onRefreshAll: () => void;
}

const CATEGORIES: WebsiteCategory[] = [
  'Phishing website',
  'Fake website',
  'Impersonation website',
  'Fake government website',
  'Fake banking/financial website',
  'Fake investment/trading website',
  'Fake loan website',
  'Fake job/recruitment website',
  'Fake e-commerce/shopping website',
  'Fake customer-care/support website',
  'Fake service-provider website',
  'Fake social-media/login page',
  'Malware/malicious download website',
  'Scam/fraud landing page',
  'Gambling/betting-related website',
  'Illegal content website',
  'Fraudulent payment website',
  'Cryptocurrency/virtual-asset scam website',
  'Other cyber-fraud website',
  'Suspicious website - category undetermined',
  'Benign/legitimate website',
];

type DetailTab = 'overview' | 'domain' | 'payments' | 'graph' | 'evidence' | 'review';

export default function InvestigationDetail({
  investigation,
  allInvestigations,
  userRole,
  csrfToken,
  onUpdated,
  onRefreshAll,
}: InvestigationDetailProps) {
  const [tab, setTab] = useState<DetailTab>('overview');
  const [decision, setDecision] = useState<HumanDecision>(investigation.review.decision);
  const [verifiedCategory, setVerifiedCategory] = useState<WebsiteCategory>(
    investigation.review.verifiedCategory
  );
  const [remarks, setRemarks] = useState(investigation.review.remarks);
  const [confirmedFlags, setConfirmedFlags] = useState<string[]>(
    investigation.review.confirmedRedFlagIds.length > 0
      ? investigation.review.confirmedRedFlagIds
      : investigation.riskAssessment.redFlags.filter((f) => f.applies).map((f) => f.id)
  );
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const {
    complaint,
    indicator,
    domainIntel,
    websiteAnalysis,
    paymentIntel,
    threatMatches,
    riskAssessment,
    evidenceFiles,
    review,
    notices,
    agentExecutions,
  } = investigation;

  const isVerifiedForNotice = review.decision === 'Confirmed' || review.decision === 'Modified';
  const activeFlags = riskAssessment.redFlags.filter((f) => f.applies);

  function riskBadgeClass(level: string) {
    switch (level) {
      case 'Critical':
        return 'bg-red-500/15 text-red-300 border-red-500/40';
      case 'High':
        return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
      case 'Medium':
        return 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40';
      default:
        return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
    }
  }

  async function handleInspect(liveNetwork: boolean) {
    setBusy(true);
    setErrMsg(null);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/investigations/${indicator.indicatorId}/inspect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-csrf-token': csrfToken },
        body: JSON.stringify({ liveNetwork }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrMsg(data.detail || data.error || 'Inspection failed');
      } else {
        onUpdated(
          data.investigation,
          `Re-ran 8-agent pipeline (${liveNetwork ? 'live SSRF-guarded' : 'offline sandbox'}).`
        );
        setStatusMsg('Agent pipeline completed and evidence manifest updated.');
      }
    } catch {
      setErrMsg('Network error during inspection');
    } finally {
      setBusy(false);
    }
  }

  async function handleReviewSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrMsg(null);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/investigations/${indicator.indicatorId}/review`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-csrf-token': csrfToken },
        body: JSON.stringify({
          decision,
          verifiedCategory,
          confirmedRedFlagIds: confirmedFlags,
          remarks,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrMsg(data.detail || data.error || 'Failed to save verification');
      } else {
        onUpdated(
          {
            ...investigation,
            indicator: { ...indicator, status: data.indicatorStatus },
            review: data.review,
          },
          `Human verification recorded: ${data.review.decision}`
        );
        setStatusMsg(`Verification recorded (${data.review.decision}).`);
      }
    } catch {
      setErrMsg('Network error saving review');
    } finally {
      setBusy(false);
    }
  }

  async function handleGenerateNotice() {
    setBusy(true);
    setErrMsg(null);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/investigations/${indicator.indicatorId}/notice`, {
        method: 'POST',
        headers: { 'x-csrf-token': csrfToken },
      });
      const data = await res.json();
      if (!res.ok) {
        setErrMsg(data.detail || data.error || 'Notice generation blocked');
      } else {
        onUpdated(
          { ...investigation, notices: [data.notice, ...notices] },
          `Draft Section 79(3)(b) notice ${data.notice.noticeId} created.`
        );
        setStatusMsg(`Draft Notice ${data.notice.noticeId} generated (SHA-256 verified).`);
      }
    } catch {
      setErrMsg('Network error generating notice');
    } finally {
      setBusy(false);
    }
  }

  async function handleAddMonitoring() {
    setBusy(true);
    setErrMsg(null);
    try {
      const res = await fetch('/api/monitoring', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-csrf-token': csrfToken },
        body: JSON.stringify({ action: 'add', indicatorId: indicator.indicatorId, intervalHours: 6 }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrMsg(data.detail || data.error || 'Could not enable monitoring');
      } else {
        setStatusMsg(`Domain ${domainIntel.domain} added to 6h periodic monitoring.`);
        onRefreshAll();
      }
    } catch {
      setErrMsg('Network error enabling monitoring');
    } finally {
      setBusy(false);
    }
  }

  function downloadNoticePdf() {
    const latest = notices[0];
    if (!latest) return;
    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    doc.setFont('courier', 'normal');
    doc.setFontSize(9);
    const lines = doc.splitTextToSize(latest.noticeText, 515);
    let y = 48;
    for (const line of lines) {
      if (y > 780) {
        doc.addPage();
        y = 48;
      }
      doc.text(line, 40, y);
      y += 12;
    }
    doc.save(`Section79_3b_Draft_${complaint.ncrpReference}.pdf`);
  }

  // Render complaint narrative with highlighted extracted span
  const nar = complaint.narrative;
  const sIdx = Math.max(0, Math.min(indicator.startOffset, nar.length));
  const eIdx = Math.max(sIdx, Math.min(indicator.endOffset, nar.length));
  const hasValidSpan = eIdx > sIdx && eIdx <= nar.length;

  return (
    <div className="space-y-5">
      {/* Header Wireframe Banner (Addendum §5) */}
      <section className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 shadow-lg">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-mono px-2 py-0.5 rounded bg-cyan-500/15 text-[var(--accent-cyan)] border border-cyan-500/30">
                {complaint.ncrpReference}
              </span>
              <span className="text-xs font-mono text-[var(--text-muted)]">
                {indicator.indicatorId} · {indicator.type}
              </span>
              <span className="text-xs font-mono px-2 py-0.5 rounded bg-[var(--bg-inset)] border border-[var(--border-subtle)]">
                Status: {indicator.status}
              </span>
              {complaint.promptInjectionDetected && (
                <span className="inline-flex items-center gap-1 text-xs font-mono px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/40">
                  <ShieldCheck className="w-3.5 h-3.5" /> Prompt Injection Quarantined
                </span>
              )}
            </div>
            <h2 className="text-xl sm:text-2xl font-bold font-mono break-all">
              {domainIntel.domain}
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              Reported: {complaint.reportedDate} · Category: {complaint.categoryReported} · Loss: INR{' '}
              {complaint.amountReportedInr.toLocaleString('en-IN')}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-4">
            <div className="text-left lg:text-right">
              <div className="text-[11px] font-mono uppercase text-[var(--text-muted)]">
                Human Verification
              </div>
              <div className="text-sm font-bold">{review.decision}</div>
              <div className="text-[11px] text-[var(--text-secondary)]">
                Rule Set: {riskAssessment.ruleVersion}
              </div>
            </div>

            <div className={`rounded-xl border px-4 py-2.5 text-center ${riskBadgeClass(riskAssessment.riskLevel)}`}>
              <div className="text-[10px] font-mono uppercase">Weighted Score</div>
              <div className="text-2xl font-extrabold font-mono">
                {riskAssessment.overallScore}/100
              </div>
              <div className="text-xs font-bold">{riskAssessment.riskLevel}</div>
            </div>
          </div>
        </div>

        {/* Action Bar */}
        <div className="mt-4 pt-4 border-t border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-2">
            {userRole !== 'ANALYST' && (
              <>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => handleInspect(false)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] hover:border-[var(--border-strong)] px-3 py-1.5 text-xs font-semibold cursor-pointer disabled:opacity-50"
                >
                  <RefreshCw className="w-3.5 h-3.5" /> Re-Run Offline Agents
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => handleInspect(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 hover:bg-cyan-500/20 px-3 py-1.5 text-xs font-semibold text-[var(--accent-cyan)] cursor-pointer disabled:opacity-50"
                >
                  <Globe className="w-3.5 h-3.5" /> Live SSRF-Guarded Probe
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleAddMonitoring}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] hover:border-[var(--border-strong)] px-3 py-1.5 text-xs font-semibold cursor-pointer disabled:opacity-50"
                >
                  <Activity className="w-3.5 h-3.5" /> Add to 6h Monitoring
                </button>
              </>
            )}
          </div>

          <a
            href={`/api/investigations/${indicator.indicatorId}/report?format=html`}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 px-3 py-1.5 text-xs font-semibold text-emerald-300"
          >
            <FileCode2 className="w-3.5 h-3.5" /> Export Self-Contained HTML Report
          </a>
        </div>

        {(statusMsg || errMsg) && (
          <div className="mt-3">
            {statusMsg && (
              <div role="status" className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300">
                {statusMsg}
              </div>
            )}
            {errMsg && (
              <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                {errMsg}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Navigation Tabs (Addendum §5) */}
      <nav aria-label="Investigation sections" className="flex flex-wrap gap-2">
        {(
          [
            ['overview', 'Overview & Risk'],
            ['domain', 'Domain & Website'],
            ['payments', 'Payments & Threat Intel'],
            ['graph', 'Relationship Graph'],
            ['evidence', 'Evidence & Agents'],
            ['review', 'Human Review & Sec 79(3)(b)'],
          ] as [DetailTab, string][]
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold border transition cursor-pointer ${
              tab === key
                ? 'border-[var(--accent-cyan)] bg-cyan-500/15 text-[var(--accent-cyan)]'
                : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            {label}
          </button>
        ))}
      </nav>

      {/* TAB 1: OVERVIEW & RISK */}
      {tab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-7 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold">Deterministic Weighted Risk Assessment</h3>
              <span className="text-xs font-mono text-[var(--text-muted)]">
                Confidence: {Math.round(riskAssessment.aiConfidence * 100)}%
              </span>
            </div>

            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
              <strong>Calibration Notice:</strong> A score of {riskAssessment.overallScore}/100 is a deterministic weighted red-flag score (<em>R = 0.20D + 0.25W + 0.25P + 0.20T + 0.10H</em>), <strong>not</strong> a probability of fraud. AI classification &quot;{riskAssessment.recommendedCategory}&quot; is advisory only.
            </div>

            <p className="text-sm text-[var(--text-secondary)] leading-relaxed">
              {riskAssessment.aiExplanation}
            </p>

            {/* 5 Component Bars */}
            <div className="space-y-3 pt-1">
              {[
                { label: 'D · Domain & Infrastructure (20%)', val: riskAssessment.componentScores.D },
                { label: 'W · Website Content & Structure (25%)', val: riskAssessment.componentScores.W },
                { label: 'P · Payment Mechanisms & Red Flags (25%)', val: riskAssessment.componentScores.P },
                { label: 'T · Threat Intelligence Feeds (20%)', val: riskAssessment.componentScores.T },
                { label: 'H · Historical Correlation (10%)', val: riskAssessment.componentScores.H },
              ].map((c) => (
                <div key={c.label}>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-[var(--text-secondary)]">{c.label}</span>
                    <span className="font-mono font-bold">{c.val}/100</span>
                  </div>
                  <div className="h-2 rounded-full bg-[var(--bg-inset)] overflow-hidden">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-cyan-500 via-amber-500 to-red-500"
                      style={{ width: `${Math.min(100, c.val)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>

            {riskAssessment.missingDataFields.length > 0 && (
              <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-3 text-xs">
                <div className="font-semibold text-[var(--text-secondary)]">
                  Missing / Unavailable Data (Isolated from positive scoring):
                </div>
                <ul className="mt-1 list-disc list-inside text-[var(--text-muted)]">
                  {riskAssessment.missingDataFields.map((m) => (
                    <li key={m}>{m}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          <div className="lg:col-span-5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
            <h3 className="text-base font-bold">Source Narrative &amp; Extracted Span</h3>
            <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-3.5 text-sm leading-relaxed">
              {hasValidSpan ? (
                <>
                  <span>{nar.slice(0, sIdx)}</span>
                  <mark className="rounded bg-cyan-500/25 px-1 text-cyan-200 font-mono text-xs">
                    {nar.slice(sIdx, eIdx)}
                  </mark>
                  <span>{nar.slice(eIdx)}</span>
                </>
              ) : (
                <span>{nar}</span>
              )}
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs font-mono">
              <div className="rounded-lg bg-[var(--bg-inset)] p-2.5 border border-[var(--border-subtle)]">
                <div className="text-[var(--text-muted)]">Normalized Value</div>
                <div className="truncate font-semibold text-[var(--accent-cyan)]">{indicator.normalizedValue}</div>
              </div>
              <div className="rounded-lg bg-[var(--bg-inset)] p-2.5 border border-[var(--border-subtle)]">
                <div className="text-[var(--text-muted)]">Source Offsets</div>
                <div className="font-semibold">
                  [{indicator.startOffset}:{indicator.endOffset}] · {indicator.extractionMethod}
                </div>
              </div>
            </div>

            {indicator.lookalikes.length > 0 && (
              <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs space-y-1">
                <div className="font-bold text-red-300">Look-alike / Homoglyph Lead Detected</div>
                {indicator.lookalikes.map((l, idx) => (
                  <div key={idx} className="font-mono text-red-200">
                    Targets {l.targetBrand} ({l.legitimateDomain}) · {l.technique} · edit distance = {l.editDistance}
                  </div>
                ))}
              </div>
            )}

            <div>
              <h4 className="text-xs font-bold uppercase tracking-wider text-[var(--text-muted)] mb-2">
                Triggered Red Flags ({activeFlags.length}/{riskAssessment.applicableCriteriaCount})
              </h4>
              <div className="space-y-2 max-h-64 overflow-auto pr-1">
                {activeFlags.map((rf) => (
                  <div key={rf.id} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-2.5 text-xs">
                    <div className="flex justify-between gap-2 font-semibold">
                      <span>[{rf.category}] {rf.label}</span>
                      <span className="font-mono text-amber-400">+{rf.weight}</span>
                    </div>
                    <p className="mt-1 text-[var(--text-secondary)]">{rf.reason}</p>
                    <div className="mt-1 font-mono text-[10px] text-[var(--text-muted)]">Ref: {rf.evidenceRef}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: DOMAIN & WEBSITE */}
      {tab === 'domain' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <section className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-3">
            <h3 className="text-base font-bold">Domain &amp; Infrastructure Enrichment</h3>
            <dl className="divide-y divide-[var(--border-subtle)] text-xs">
              {[
                ['Domain', domainIntel.domain],
                ['Registrar', domainIntel.registrar],
                ['Domain Age / Created', domainIntel.domainAgeDays !== null ? `${domainIntel.domainAgeDays} days (${domainIntel.creationDate})` : 'Unavailable'],
                ['Status', domainIntel.domainStatus],
                ['Resolved IPs', domainIntel.resolvedIps.join(', ') || 'Unavailable'],
                ['Hosting / ASN', `${domainIntel.asn} · ${domainIntel.hostingOrg}`],
                ['CDN / Proxy', domainIntel.cdnProxy ?? 'None detected'],
                ['Nameservers', domainIntel.nameservers.join(', ')],
                ['SSL Issuer', domainIntel.sslIssuer ?? 'Unavailable'],
                ['Freshness / Source', `${domainIntel.freshness} · ${domainIntel.source}`],
              ].map(([k, v]) => (
                <div key={k} className="py-2 flex justify-between gap-4">
                  <dt className="text-[var(--text-muted)] shrink-0">{k}</dt>
                  <dd className="font-mono text-right break-all">{v}</dd>
                </div>
              ))}
            </dl>
          </section>

          <section className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold">Isolated Website Inspection</h3>
              <span
                className={`text-xs font-mono px-2 py-0.5 rounded border ${
                  websiteAnalysis.ssrfValidated
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                    : 'border-red-500/40 bg-red-500/10 text-red-300'
                }`}
              >
                {websiteAnalysis.ssrfValidated ? 'SSRF GUARD PASSED' : 'SSRF BLOCKED'}
              </span>
            </div>

            <dl className="divide-y divide-[var(--border-subtle)] text-xs">
              {[
                ['Original URL', websiteAnalysis.originalUrl],
                ['Final Redirected URL', websiteAnalysis.finalUrl],
                ['HTTP Status / Outcome', `${websiteAnalysis.httpStatus ?? 'N/A'} · ${websiteAnalysis.accessStatus}`],
                ['Page Title', websiteAnalysis.pageTitle],
                ['Forms Detected', `Login=${websiteAnalysis.detectedElements.hasLoginForm ? 'Yes' : 'No'} | Reg=${websiteAnalysis.detectedElements.hasRegistrationForm ? 'Yes' : 'No'} | Payment=${websiteAnalysis.detectedElements.hasPaymentForm ? 'Yes' : 'No'}`],
                ['Screenshot SHA-256', websiteAnalysis.screenshotHash],
              ].map(([k, v]) => (
                <div key={k} className="py-2 flex justify-between gap-4">
                  <dt className="text-[var(--text-muted)] shrink-0">{k}</dt>
                  <dd className="font-mono text-right break-all">{v}</dd>
                </div>
              ))}
            </dl>

            <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-3 space-y-1.5">
              <div className="text-[11px] font-mono uppercase text-[var(--text-muted)]">
                Sanitized Visible Text Snapshot (Untrusted Data Quarantined)
              </div>
              <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                {websiteAnalysis.visibleText}
              </p>
            </div>
          </section>
        </div>
      )}

      {/* TAB 3: PAYMENTS & THREAT INTEL */}
      {tab === 'payments' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <section className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold flex items-center gap-2">
                <CreditCard className="w-4 h-4 text-[var(--accent-cyan)]" /> Payment Intelligence (Passive)
              </h3>
              <span className="font-mono text-sm font-bold text-amber-300">
                P = {paymentIntel.paymentScore}/100
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2.5 text-xs">
              <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-2.5">
                <div className="text-[var(--text-muted)]">Advertised Modes</div>
                <div className="font-semibold mt-0.5">{paymentIntel.paymentModes.join(', ') || 'None'}</div>
              </div>
              <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-2.5">
                <div className="text-[var(--text-muted)]">UPI Identifiers</div>
                <div className="font-mono mt-0.5">{paymentIntel.upiIds.join(', ') || 'None'}</div>
              </div>
              <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-2.5">
                <div className="text-[var(--text-muted)]">Gateway / Domain</div>
                <div className="font-semibold mt-0.5">{paymentIntel.paymentGateway ?? 'Not Identified'}</div>
              </div>
              <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-2.5">
                <div className="text-[var(--text-muted)]">Anonymous / Illegal Gateway</div>
                <div className="font-semibold mt-0.5">
                  {paymentIntel.anonymousPaymentIndicator ? 'Yes' : 'No'} · {paymentIntel.illegalGatewayIndicator}
                </div>
              </div>
            </div>

            <p className="text-xs text-[var(--text-secondary)]">{paymentIntel.aiExplanation}</p>

            <div className="space-y-2">
              {paymentIntel.redFlags.map((rf) => (
                <div
                  key={rf.id}
                  className={`rounded-lg border p-2.5 text-xs flex justify-between items-start gap-2 ${
                    rf.applies
                      ? 'border-amber-500/40 bg-amber-500/10'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-inset)] opacity-60'
                  }`}
                >
                  <div>
                    <div className="font-semibold">{rf.label}</div>
                    <div className="text-[var(--text-secondary)]">{rf.reason}</div>
                  </div>
                  <span className="font-mono font-bold shrink-0">
                    {rf.applies ? `+${rf.weight}` : '0'}
                  </span>
                </div>
              ))}
            </div>
          </section>

          <section className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
            <h3 className="text-base font-bold">Authorised Threat Intelligence Feeds</h3>
            <p className="text-xs text-[var(--text-secondary)]">
              Matches against internal NCRP blacklists and authorised feeds. Note: &quot;Not Found&quot; is never interpreted as &quot;Safe&quot;.
            </p>
            <div className="space-y-3">
              {threatMatches.map((tm, i) => (
                <div key={i} className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-4 space-y-1.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold">{tm.source}</span>
                    <span
                      className={`px-2 py-0.5 rounded font-mono font-semibold ${
                        tm.matchStatus === 'Confirmed Blacklisted'
                          ? 'bg-red-500/20 text-red-300'
                          : tm.matchStatus === 'Reported' || tm.matchStatus === 'Suspected'
                          ? 'bg-amber-500/20 text-amber-300'
                          : 'bg-slate-700 text-slate-300'
                      }`}
                    >
                      {tm.matchStatus}
                    </span>
                  </div>
                  <div className="text-[var(--text-secondary)]">{tm.category}</div>
                  <div className="font-mono text-[11px] text-[var(--text-muted)]">
                    Basis: {tm.matchBasis} · Confidence: {Math.round(tm.confidence * 100)}%
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {/* TAB 4: GRAPH */}
      {tab === 'graph' && (
        <InfrastructureGraph
          investigations={allInvestigations}
          selectedIndicatorId={indicator.indicatorId}
        />
      )}

      {/* TAB 5: EVIDENCE & AGENTS */}
      {tab === 'evidence' && (
        <div className="space-y-5">
          <section className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-3">
            <h3 className="text-base font-bold">Immutable Evidence Register (SHA-256 Verified)</h3>
            <div className="table-wrapper">
              <table className="w-full text-xs">
                <thead>
                  <tr className="text-left text-[var(--text-muted)] border-b border-[var(--border-subtle)]">
                    <th className="py-2 pr-3">Evidence ID</th>
                    <th className="py-2 pr-3">Type</th>
                    <th className="py-2 pr-3">Artifact</th>
                    <th className="py-2 pr-3">SHA-256 Digest</th>
                    <th className="py-2 pr-3">Capture Time</th>
                    <th className="py-2">Integrity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {evidenceFiles.map((ev) => (
                    <tr key={ev.evidenceId}>
                      <td className="py-2.5 pr-3 font-mono text-[var(--accent-cyan)]">{ev.evidenceId}</td>
                      <td className="py-2.5 pr-3">{ev.evidenceType}</td>
                      <td className="py-2.5 pr-3 font-mono">{ev.filename}</td>
                      <td className="py-2.5 pr-3 font-mono text-[11px]">{ev.sha256.slice(0, 24)}…</td>
                      <td className="py-2.5 pr-3 font-mono">{ev.captureTime.slice(0, 19)}</td>
                      <td className="py-2.5">
                        <span className="inline-flex items-center gap-1 text-emerald-300 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" /> {ev.verifiedStatus}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-3">
            <h3 className="text-base font-bold">8-Agent Orchestrator Execution Trace</h3>
            <div className="table-wrapper">
              <table className="w-full text-xs">
                <thead>
                  <tr className="text-left text-[var(--text-muted)] border-b border-[var(--border-subtle)]">
                    <th className="py-2 pr-3">Agent</th>
                    <th className="py-2 pr-3">Job Status</th>
                    <th className="py-2 pr-3">Allowlisted Tools</th>
                    <th className="py-2 pr-3">Schema</th>
                    <th className="py-2 pr-3">Duration</th>
                    <th className="py-2">Summary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {agentExecutions.map((ag) => (
                    <tr key={ag.jobId}>
                      <td className="py-2.5 pr-3 font-mono text-[var(--accent-cyan)]">{ag.agentName}</td>
                      <td className="py-2.5 pr-3 font-mono">{ag.status}</td>
                      <td className="py-2.5 pr-3 font-mono text-[11px]">{ag.toolCalls.join(', ')}</td>
                      <td className="py-2.5 pr-3">{ag.schemaValidated ? 'Valid' : 'Failed'}</td>
                      <td className="py-2.5 pr-3 font-mono">{ag.durationMs} ms</td>
                      <td className="py-2.5 text-[var(--text-secondary)]">{ag.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* TAB 6: MANDATORY HUMAN REVIEW & SECTION 79(3)(b) NOTICE */}
      {tab === 'review' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <form
            onSubmit={handleReviewSubmit}
            className="lg:col-span-6 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold flex items-center gap-2">
                <Scale className="w-4 h-4 text-[var(--accent-cyan)]" /> Mandatory Officer Verification
              </h3>
              <span className="text-[11px] font-mono text-[var(--text-muted)]">
                Role: {userRole}
              </span>
            </div>

            {userRole === 'ANALYST' && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
                <strong>RBAC Restriction:</strong> As an <code>ANALYST</code>, you can add remarks or mark &quot;Requires Further Examination&quot;, but final confirmation/rejection is blocked by backend RBAC.
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="review-decision" className="block text-xs font-semibold text-[var(--text-secondary)] mb-1">
                  Officer Decision
                </label>
                <select
                  id="review-decision"
                  value={decision}
                  onChange={(e) => setDecision(e.target.value as HumanDecision)}
                  className="w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3 py-2 text-sm"
                >
                  <option value="Pending">Pending</option>
                  <option value="Confirmed">Accept AI Classification (Confirmed)</option>
                  <option value="Modified">Modify Classification</option>
                  <option value="Requires Further Examination">Requires Further Examination</option>
                  <option value="Rejected">Reject AI Classification</option>
                  <option value="Benign / False Positive">Mark Benign / False Positive</option>
                </select>
              </div>

              <div>
                <label htmlFor="review-category" className="block text-xs font-semibold text-[var(--text-secondary)] mb-1">
                  Verified Website / Fraud Category
                </label>
                <select
                  id="review-category"
                  value={verifiedCategory}
                  onChange={(e) => setVerifiedCategory(e.target.value as WebsiteCategory)}
                  className="w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3 py-2 text-sm"
                >
                  {CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div>
              <div className="text-xs font-semibold text-[var(--text-secondary)] mb-1.5">
                Confirm Individual Red Flags
              </div>
              <div className="space-y-1.5 max-h-40 overflow-auto rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-2.5">
                {activeFlags.map((rf) => {
                  const checked = confirmedFlags.includes(rf.id);
                  return (
                    <label key={rf.id} className="flex items-center gap-2 text-xs cursor-pointer">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() =>
                          setConfirmedFlags((prev) =>
                            checked ? prev.filter((id) => id !== rf.id) : [...prev, rf.id]
                          )
                        }
                      />
                      <span>[{rf.category}] {rf.label} (+{rf.weight})</span>
                    </label>
                  );
                })}
              </div>
            </div>

            <div>
              <label htmlFor="review-remarks" className="block text-xs font-semibold text-[var(--text-secondary)] mb-1">
                Reviewer Remarks &amp; Supporting Observations
              </label>
              <textarea
                id="review-remarks"
                rows={3}
                required
                value={remarks}
                onChange={(e) => setRemarks(e.target.value)}
                className="w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3 py-2 text-sm"
              />
            </div>

            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs py-2.5 px-4 cursor-pointer disabled:opacity-60"
            >
              {busy ? 'Recording Audit-Chained Decision…' : 'Record Officer Verification'}
            </button>
          </form>

          {/* Section 79(3)(b) Draft Notice Generator */}
          <section className="lg:col-span-6 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold flex items-center gap-2">
                <FileText className="w-4 h-4 text-[var(--accent-cyan)]" /> Section 79(3)(b) Draft Notice
              </h3>
              <span className="text-[11px] font-mono text-[var(--text-muted)]">
                Template: ITACT-79-3B-2026.2
              </span>
            </div>

            {!isVerifiedForNotice ? (
              <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 space-y-2 text-xs text-amber-200">
                <div className="flex items-center gap-2 font-bold">
                  <Lock className="w-4 h-4 text-amber-400" /> Mandatory Human-in-the-Loop Gate Active
                </div>
                <p>
                  Section 79(3)(b) takedown/blocking drafts cannot be generated until an authorised officer sets Human Verification to <strong>Confirmed</strong> or <strong>Modified</strong> (current status: <code>{review.decision}</code>).
                </p>
              </div>
            ) : (
              <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-200 flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
                <span>
                  Verified by {review.reviewerName} as <strong>{review.verifiedCategory}</strong>. Ready to draft legal notice (draft only; formal issuance remains outside automated AI execution).
                </span>
              </div>
            )}

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy || !isVerifiedForNotice || userRole === 'ANALYST'}
                onClick={handleGenerateNotice}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 text-slate-950 font-bold text-xs px-4 py-2 cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5" /> Generate Sec 79(3)(b) Draft
              </button>

              {notices.length > 0 && isVerifiedForNotice && (
                <>
                  <button
                    type="button"
                    onClick={downloadNoticePdf}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2 text-xs font-semibold cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" /> Download PDF
                  </button>
                  <a
                    href={`/api/investigations/${indicator.indicatorId}/notice?format=docx`}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2 text-xs font-semibold"
                  >
                    <Download className="w-3.5 h-3.5" /> Download DOCX
                  </a>
                </>
              )}
            </div>

            {notices[0] ? (
              <pre className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-3 text-[11px] font-mono overflow-auto max-h-72 whitespace-pre-wrap text-[var(--text-secondary)]">
                {notices[0].noticeText}
              </pre>
            ) : (
              <div className="rounded-lg border border-dashed border-[var(--border-subtle)] p-6 text-center text-xs text-[var(--text-muted)]">
                <AlertTriangle className="w-5 h-5 mx-auto mb-1.5 opacity-60" />
                No Section 79(3)(b) notice drafted for this indicator yet.
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
