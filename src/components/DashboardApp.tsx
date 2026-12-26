'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  Download,
  FileSpreadsheet,
  LayoutDashboard,
  LogOut,
  Network,
  PlusCircle,
  Search,
  ShieldAlert,
  Sliders,
  Sun,
  Moon,
  ChevronRight,
  CheckCircle2,
  Clock,
  Lock,
} from 'lucide-react';
import type { InvestigationBundle, MonitoringRecord, RiskConfig } from '@/lib/types';
import LoginGate, { type AuthUser } from './LoginGate';
import PoliceEmblem from './PoliceEmblem';
import InfrastructureGraph from './InfrastructureGraph';
import IngestModal from './IngestModal';
import InvestigationDetail from './InvestigationDetail';
import SecurityConsole from './SecurityConsole';
import { MonitoringPanel, RulesConfigPanel } from './MonitoringAndRules';

type ViewKey = 'overview' | 'detail' | 'graph' | 'monitoring' | 'security' | 'rules';

export default function DashboardApp() {
  const [authChecked, setAuthChecked] = useState(false);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [csrfToken, setCsrfToken] = useState<string>('');
  const [view, setView] = useState<ViewKey>('overview');
  const [theme, setTheme] = useState<'daylight' | 'night'>('daylight');

  const [investigations, setInvestigations] = useState<InvestigationBundle[]>([]);
  const [hiddenByScope, setHiddenByScope] = useState(0);
  const [monitoring, setMonitoring] = useState<MonitoringRecord[]>([]);
  const [riskConfig, setRiskConfig] = useState<RiskConfig | null>(null);
  const [blacklistedDomains, setBlacklistedDomains] = useState<string[]>([]);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<string>('ALL');
  const [sortBy, setSortBy] = useState<'score' | 'date'>('score');
  const [ingestOpen, setIngestOpen] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const loadWorkspace = useCallback(async () => {
    const res = await fetch('/api/investigations');
    if (res.status === 401) {
      setUser(null);
      return;
    }
    if (!res.ok) return;
    const data = await res.json();
    setInvestigations(data.investigations ?? []);
    setHiddenByScope(data.hiddenByCaseScope ?? 0);
    setMonitoring(data.monitoring ?? []);
    setRiskConfig(data.riskConfig ?? null);
    setBlacklistedDomains(data.blacklistedDomains ?? []);
    setSelectedId((prev) => prev ?? data.investigations?.[0]?.indicator?.indicatorId ?? null);
  }, []);

  useEffect(() => {
    async function checkSession() {
      try {
        const res = await fetch('/api/auth/session');
        const data = await res.json();
        if (data.authenticated && data.user) {
          setUser(data.user);
          setCsrfToken(data.csrfToken ?? '');
          await loadWorkspace();
        }
      } finally {
        setAuthChecked(true);
      }
    }
    checkSession();
  }, [loadWorkspace]);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 10000);
    return () => clearTimeout(timer);
  }, [toast]);

  function toggleTheme() {
    const next = theme === 'daylight' ? 'night' : 'daylight';
    setTheme(next);
    if (next === 'night') {
      document.documentElement.setAttribute('data-theme', 'night');
    } else {
      document.documentElement.removeAttribute('data-theme');
    }
  }

  async function handleLogout() {
    await fetch('/api/auth/logout', { method: 'POST' });
    setUser(null);
    setCsrfToken('');
    setInvestigations([]);
    setView('overview');
  }

  const filteredInvestigations = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return [...investigations]
      .filter((inv) => {
        if (riskFilter !== 'ALL' && inv.riskAssessment.riskLevel !== riskFilter) return false;
        if (!q) return true;
        return (
          inv.complaint.ncrpReference.toLowerCase().includes(q) ||
          inv.domainIntel.domain.toLowerCase().includes(q) ||
          inv.riskAssessment.recommendedCategory.toLowerCase().includes(q) ||
          inv.paymentIntel.upiIds.some((u) => u.includes(q))
        );
      })
      .sort((a, b) =>
        sortBy === 'score'
          ? b.riskAssessment.overallScore - a.riskAssessment.overallScore
          : b.complaint.reportedDate.localeCompare(a.complaint.reportedDate)
      );
  }, [investigations, searchQuery, riskFilter, sortBy]);

  const selectedBundle = useMemo(
    () =>
      investigations.find((i) => i.indicator.indicatorId === selectedId) ??
      investigations[0] ??
      null,
    [investigations, selectedId]
  );

  const stats = useMemo(() => {
    const critical = investigations.filter((i) => i.riskAssessment.riskLevel === 'Critical').length;
    const high = investigations.filter((i) => i.riskAssessment.riskLevel === 'High').length;
    const pending = investigations.filter((i) => i.review.decision === 'Pending').length;
    const activeAlerts = monitoring.reduce(
      (acc, m) => acc + m.alerts.filter((a) => !a.acknowledged).length,
      0
    );
    return { critical, high, pending, activeAlerts };
  }, [investigations, monitoring]);

  if (!authChecked) {
    return (
      <div className="min-h-screen flex items-center justify-center text-sm font-mono text-[var(--text-secondary)]">
        Verifying officer credentials &amp; cryptographic session…
      </div>
    );
  }

  if (!user) {
    return (
      <LoginGate
        onAuthenticated={async (authUser, token) => {
          setUser(authUser);
          setCsrfToken(token);
          await loadWorkspace();
        }}
      />
    );
  }

  return (
    <div className="min-h-screen flex flex-col bg-[var(--bg-canvas)]">
      {/* Official Classification Strip */}
      <div className="bg-[var(--bg-masthead-strip)] text-[var(--text-muted-masthead)] text-[11px] font-mono tracking-wider py-1 px-4 flex flex-wrap items-center justify-between gap-2 border-b border-[#C99A3B]/35">
        <span>CYBER CRIME WING · NCRP DIGITAL INTELLIGENCE &amp; PATROLLING COMMAND</span>
        <span className="inline-flex items-center gap-1.5 text-[#E5C16C]">
          <Lock className="w-3 h-3" aria-hidden="true" />
          SESSION INTEGRITY VERIFIED · BADGE {user.badgeNumber}
        </span>
      </div>

      {/* Official Police Masthead & Primary Navigation */}
      <header className="sticky top-0 z-30 bg-[var(--bg-masthead)] text-[var(--text-on-masthead)] border-b-2 border-[#C99A3B] shadow-md">
        <div className="mx-auto max-w-[1440px] px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <PoliceEmblem className="w-10 h-10 shrink-0" />
            <div>
              <div className="flex items-center gap-2">
                <span className="font-bold tracking-tight text-base sm:text-lg">
                  NCRP Sentinel Command Portal
                </span>
                <span className="hidden sm:inline-block text-[10px] font-mono px-2 py-0.5 rounded border border-[#C99A3B]/50 bg-[#C99A3B]/15 text-[#E5C16C]">
                  {user.role}
                </span>
              </div>
              <p className="text-[11px] text-[var(--text-muted-masthead)] font-mono">
                Officer on Duty: {user.displayName} ({user.badgeNumber})
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {hiddenByScope > 0 && (
              <span className="text-[11px] font-mono px-2.5 py-1 rounded border border-[#C99A3B]/60 bg-[#C99A3B]/15 text-[#E5C16C]">
                Case Scope Enforced ({hiddenByScope} restricted)
              </span>
            )}

            {user.role !== 'ANALYST' && (
              <button
                type="button"
                onClick={() => setIngestOpen(true)}
                className="inline-flex items-center gap-1.5 rounded bg-[#C99A3B] hover:bg-[#d8aa4a] text-[#081529] font-bold text-xs px-3.5 py-2 cursor-pointer shadow-sm"
              >
                <PlusCircle className="w-4 h-4" /> Register / Ingest NCRP Case
              </button>
            )}

            <button
              type="button"
              onClick={toggleTheme}
              title={theme === 'daylight' ? 'Switch to Night Duty Mode' : 'Switch to Formal Daylight Mode'}
              aria-label="Toggle color theme"
              className="inline-flex items-center gap-1.5 px-2.5 py-2 rounded border border-white/20 bg-white/10 hover:bg-white/15 text-xs font-medium cursor-pointer"
            >
              {theme === 'daylight' ? <Moon className="w-3.5 h-3.5" /> : <Sun className="w-3.5 h-3.5" />}
              <span className="hidden md:inline">{theme === 'daylight' ? 'Night Duty' : 'Daylight'}</span>
            </button>

            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded border border-white/20 bg-white/10 hover:bg-red-900/60 px-3 py-2 text-xs font-semibold cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" /> Sign Out
            </button>
          </div>
        </div>

        {/* Sub-Navigation Bar */}
        <nav aria-label="Primary portal sections" className="bg-[var(--bg-surface)] text-[var(--text-primary)] border-t border-[var(--border-subtle)]">
          <div className="mx-auto max-w-[1440px] px-4 sm:px-6 flex flex-wrap gap-1">
            {(
              [
                ['overview', 'Command Register', LayoutDashboard],
                ['detail', 'Case Investigation File', Search],
                ['graph', 'Infrastructure Correlation', Network],
                ['monitoring', `Domain Monitoring (${stats.activeAlerts})`, Activity],
                ['security', 'Security & MCP Controls', ShieldAlert],
                ['rules', 'Risk Policy & Blacklists', Sliders],
              ] as [ViewKey, string, React.ElementType][]
            ).map(([key, label, Icon]) => {
              const active = view === key;
              return (
                <button
                  key={key}
                  type="button"
                  onClick={() => setView(key)}
                  className={`inline-flex items-center gap-1.5 px-3.5 py-2.5 text-xs font-semibold border-b-2 transition cursor-pointer ${
                    active
                      ? 'border-[var(--police-gold)] text-[var(--police-navy)] bg-[var(--bg-elevated)]'
                      : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{label}</span>
                </button>
              );
            })}
          </div>
        </nav>
      </header>

      <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 sm:px-6 py-6 space-y-5">
        {toast && (
          <div
            role="status"
            className="rounded-md border border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] px-4 py-3 text-xs text-[var(--status-ok-text)] flex items-center justify-between gap-2 font-medium"
          >
            <span>{toast}</span>
            <button type="button" onClick={() => setToast(null)} className="font-mono underline cursor-pointer">
              Dismiss
            </button>
          </div>
        )}

        {/* VIEW: COMMAND REGISTER */}
        {view === 'overview' && (
          <div className="space-y-5">
            {/* KPI Summary Row */}
            <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="official-panel p-4 border-l-4 border-l-[var(--police-navy)]">
                <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  Assigned NCRP Cases
                </div>
                <div className="mt-1.5 text-3xl font-bold font-mono text-[var(--text-primary)]">
                  {investigations.length}
                </div>
                <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
                  6-server MCP enriched · SHA-256 manifest
                </div>
              </div>

              <div className="official-panel p-4 border-l-4 border-l-[#B91C1C]">
                <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-[var(--status-critical-text)]">
                  <span>Critical / High Risk</span>
                  <AlertOctagon className="w-4 h-4" />
                </div>
                <div className="mt-1.5 text-3xl font-bold font-mono text-[var(--status-critical-text)]">
                  {stats.critical + stats.high}
                </div>
                <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
                  {stats.critical} Critical (≥75) · {stats.high} High (50–74)
                </div>
              </div>

              <div className="official-panel p-4 border-l-4 border-l-[#B48327]">
                <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-[var(--status-high-text)]">
                  <span>Pending Officer Review</span>
                  <Clock className="w-4 h-4" />
                </div>
                <div className="mt-1.5 text-3xl font-bold font-mono text-[var(--status-high-text)]">
                  {stats.pending}
                </div>
                <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
                  Verification required before Sec 79(3)(b) draft
                </div>
              </div>

              <div className="official-panel p-4 border-l-4 border-l-[#1D4ED8]">
                <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-[var(--status-medium-text)]">
                  <span>Monitoring Alerts</span>
                  <Activity className="w-4 h-4" />
                </div>
                <div className="mt-1.5 text-3xl font-bold font-mono text-[var(--status-medium-text)]">
                  {stats.activeAlerts}
                </div>
                <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
                  Across {monitoring.length} authorised domain(s)
                </div>
              </div>
            </section>

            {/* Filter & Consolidated Export Toolbar */}
            <section className="official-panel p-4 flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-[260px]">
                <div className="relative flex-1 max-w-sm">
                  <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)]" />
                  <input
                    type="search"
                    aria-label="Search investigations"
                    placeholder="Search NCRP ref, domain, UPI, or fraud category…"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="w-full rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] pl-9 pr-3 py-2 text-xs"
                  />
                </div>

                <select
                  aria-label="Filter by risk level"
                  value={riskFilter}
                  onChange={(e) => setRiskFilter(e.target.value)}
                  className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-xs"
                >
                  <option value="ALL">All Risk Bands</option>
                  <option value="Critical">Critical (75–100)</option>
                  <option value="High">High (50–74)</option>
                  <option value="Medium">Medium (25–49)</option>
                  <option value="Low">Low (0–24)</option>
                </select>

                <select
                  aria-label="Sort cases"
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value as 'score' | 'date')}
                  className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-xs"
                >
                  <option value="score">Sort by Risk Score</option>
                  <option value="date">Sort by Reported Date</option>
                </select>
              </div>

              <div className="flex flex-wrap gap-2">
                <a
                  href="/api/investigations/all/report?format=csv"
                  className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] hover:border-[var(--border-strong)] px-3 py-2 text-xs font-semibold text-[var(--text-primary)]"
                >
                  <Download className="w-3.5 h-3.5" /> Export CSV Register
                </a>
                <a
                  href="/api/investigations/all/report?format=xlsx"
                  className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] hover:border-[var(--border-strong)] px-3 py-2 text-xs font-semibold text-[var(--text-primary)]"
                >
                  <FileSpreadsheet className="w-3.5 h-3.5" /> Export XLSX Register
                </a>
              </div>
            </section>

            {/* Consolidated Case Docket Table */}
            <section className="official-panel overflow-hidden">
              <div className="px-5 py-3.5 border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)] flex items-center justify-between">
                <h2 className="text-sm font-bold uppercase tracking-wider text-[var(--text-primary)]">
                  Consolidated Cyber Patrolling Case Register
                </h2>
                <span className="text-xs font-mono text-[var(--text-muted)]">
                  Showing {filteredInvestigations.length} of {investigations.length} scoped records
                </span>
              </div>

              <div className="table-wrapper p-4" tabIndex={0} role="region" aria-label="NCRP Intelligence Table">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="text-left text-[var(--text-muted)] uppercase tracking-wider text-[11px] border-b border-[var(--border-subtle)]">
                      <th className="py-2.5 pr-3">Complaint Ref</th>
                      <th className="py-2.5 pr-3">Domain / Infrastructure</th>
                      <th className="py-2.5 pr-3">Advisory Classification</th>
                      <th className="py-2.5 pr-3">Threat Feed</th>
                      <th className="py-2.5 pr-3">Payment / UPI</th>
                      <th className="py-2.5 pr-3">Weighted Score</th>
                      <th className="py-2.5 pr-3">Officer Status</th>
                      <th className="py-2.5 text-right">Docket</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-subtle)]">
                    {filteredInvestigations.map((inv) => {
                      const tm = inv.threatMatches[0];
                      return (
                        <tr
                          key={inv.indicator.indicatorId}
                          className="hover:bg-[var(--bg-elevated)] transition"
                        >
                          <td className="py-3 pr-3 font-mono whitespace-nowrap">
                            <div className="font-bold text-[var(--police-navy)]">
                              {inv.complaint.ncrpReference}
                            </div>
                            <div className="text-[10px] text-[var(--text-muted)]">
                              {inv.complaint.reportedDate}
                            </div>
                          </td>
                          <td className="py-3 pr-3">
                            <div className="font-mono font-semibold text-[var(--text-primary)]">
                              {inv.domainIntel.domain}
                            </div>
                            <div className="text-[10px] text-[var(--text-muted)] font-mono">
                              {inv.domainIntel.resolvedIps[0] ?? 'N/A'} · {inv.domainIntel.asn}
                            </div>
                          </td>
                          <td className="py-3 pr-3">
                            <div className="font-medium">{inv.riskAssessment.recommendedCategory}</div>
                            <div className="text-[10px] text-[var(--text-muted)]">
                              Advisory Confidence: {Math.round(inv.riskAssessment.aiConfidence * 100)}%
                            </div>
                          </td>
                          <td className="py-3 pr-3 whitespace-nowrap font-mono">
                            <span
                              className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${
                                tm?.matchStatus === 'Confirmed Blacklisted'
                                  ? 'bg-[var(--status-critical-bg)] border-[var(--status-critical-border)] text-[var(--status-critical-text)]'
                                  : tm?.matchStatus === 'Reported' || tm?.matchStatus === 'Suspected'
                                  ? 'bg-[var(--status-high-bg)] border-[var(--status-high-border)] text-[var(--status-high-text)]'
                                  : 'bg-[var(--bg-inset)] border-[var(--border-subtle)] text-[var(--text-secondary)]'
                              }`}
                            >
                              {tm?.matchStatus ?? 'Unknown'}
                            </span>
                          </td>
                          <td className="py-3 pr-3">
                            <div>{inv.paymentIntel.paymentModes.slice(0, 2).join(', ') || 'None'}</div>
                            <div className="font-mono text-[10px] text-[var(--text-muted)]">
                              {inv.paymentIntel.upiIds[0] ?? `P=${inv.paymentIntel.paymentScore}/100`}
                            </div>
                          </td>
                          <td className="py-3 pr-3 whitespace-nowrap">
                            <span
                              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border font-mono font-bold ${
                                inv.riskAssessment.riskLevel === 'Critical'
                                  ? 'bg-[var(--status-critical-bg)] border-[var(--status-critical-border)] text-[var(--status-critical-text)]'
                                  : inv.riskAssessment.riskLevel === 'High'
                                  ? 'bg-[var(--status-high-bg)] border-[var(--status-high-border)] text-[var(--status-high-text)]'
                                  : inv.riskAssessment.riskLevel === 'Medium'
                                  ? 'bg-[var(--status-medium-bg)] border-[var(--status-medium-border)] text-[var(--status-medium-text)]'
                                  : 'bg-[var(--status-ok-bg)] border-[var(--status-ok-border)] text-[var(--status-ok-text)]'
                              }`}
                            >
                              {inv.riskAssessment.overallScore}/100 ({inv.riskAssessment.riskLevel})
                            </span>
                          </td>
                          <td className="py-3 pr-3 whitespace-nowrap">
                            <span className="inline-flex items-center gap-1 text-xs font-medium">
                              {inv.review.decision === 'Confirmed' ? (
                                <CheckCircle2 className="w-3.5 h-3.5 text-[var(--status-ok-text)]" />
                              ) : (
                                <Clock className="w-3.5 h-3.5 text-[var(--status-high-text)]" />
                              )}
                              {inv.review.decision}
                            </span>
                          </td>
                          <td className="py-3 text-right">
                            <button
                              type="button"
                              onClick={() => {
                                setSelectedId(inv.indicator.indicatorId);
                                setView('detail');
                              }}
                              className="inline-flex items-center gap-1 rounded bg-[var(--police-navy)] hover:bg-[var(--police-navy-hover)] px-2.5 py-1.5 text-xs font-semibold text-white cursor-pointer"
                            >
                              Open File <ChevronRight className="w-3.5 h-3.5" />
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}

        {/* VIEW: CASE INVESTIGATION FILE */}
        {view === 'detail' && selectedBundle && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="case-switcher" className="text-xs font-bold uppercase tracking-wider text-[var(--text-secondary)]">
                Active Case Docket:
              </label>
              <select
                id="case-switcher"
                value={selectedBundle.indicator.indicatorId}
                onChange={(e) => setSelectedId(e.target.value)}
                className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-mono"
              >
                {investigations.map((inv) => (
                  <option key={inv.indicator.indicatorId} value={inv.indicator.indicatorId}>
                    {inv.complaint.ncrpReference} — {inv.domainIntel.domain} ({inv.riskAssessment.overallScore}/100)
                  </option>
                ))}
              </select>
            </div>

            <InvestigationDetail
              key={selectedBundle.indicator.indicatorId}
              investigation={selectedBundle}
              allInvestigations={investigations}
              userRole={user.role}
              csrfToken={csrfToken}
              onUpdated={(updated, message) => {
                setInvestigations((prev) =>
                  prev.map((item) =>
                    item.indicator.indicatorId === updated.indicator.indicatorId ? updated : item
                  )
                );
                setToast(message);
              }}
              onRefreshAll={loadWorkspace}
            />
          </div>
        )}

        {/* VIEW: INFRASTRUCTURE CORRELATION */}
        {view === 'graph' && (
          <InfrastructureGraph investigations={investigations} selectedIndicatorId={null} />
        )}

        {/* VIEW: PERIODIC MONITORING */}
        {view === 'monitoring' && (
          <MonitoringPanel
            monitors={monitoring}
            csrfToken={csrfToken}
            userRole={user.role}
            onRefresh={loadWorkspace}
          />
        )}

        {/* VIEW: SECURITY & 6-MCP CONTROLS */}
        {view === 'security' && <SecurityConsole csrfToken={csrfToken} />}

        {/* VIEW: RISK POLICY & BLACKLISTS */}
        {view === 'rules' && riskConfig && (
          <RulesConfigPanel
            config={riskConfig}
            blacklistedDomains={blacklistedDomains}
            userRole={user.role}
            csrfToken={csrfToken}
            onSaved={loadWorkspace}
          />
        )}
      </main>

      <IngestModal
        open={ingestOpen}
        csrfToken={csrfToken}
        onClose={() => setIngestOpen(false)}
        onSessionExpired={() => {
          setUser(null);
          setCsrfToken('');
        }}
        onIngested={(newItems, summary) => {
          if (newItems.length > 0) {
            setInvestigations((prev) => {
              const existingIds = new Set(newItems.map((n) => n.indicator.indicatorId));
              return [...newItems, ...prev.filter((p) => !existingIds.has(p.indicator.indicatorId))];
            });
            setSelectedId(newItems[0].indicator.indicatorId);
            setView('detail');
          }
          setToast(summary);
        }}
      />
    </div>
  );
}
