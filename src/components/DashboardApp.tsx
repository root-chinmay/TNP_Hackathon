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
  Shield,
  ShieldAlert,
  Sliders,
  Sun,
  Moon,
  ChevronRight,
  CheckCircle2,
  Clock,
} from 'lucide-react';
import type { InvestigationBundle, MonitoringRecord, RiskConfig } from '@/lib/types';
import LoginGate, { type AuthUser } from './LoginGate';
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
  const [theme, setTheme] = useState<'night' | 'daylight'>('night');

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

  function toggleTheme() {
    const next = theme === 'night' ? 'daylight' : 'night';
    setTheme(next);
    if (next === 'daylight') {
      document.documentElement.setAttribute('data-theme', 'daylight');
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
        Verifying cryptographic session…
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
    <div className="min-h-screen flex flex-col cyber-grid-bg">
      {/* Top Security & Operations Header */}
      <header className="sticky top-0 z-30 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]/95 backdrop-blur-md">
        <div className="mx-auto max-w-[1440px] px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center text-[var(--accent-cyan)]">
              <Shield className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="font-bold tracking-tight text-base">NCRP Sentinel</span>
                <span className="hidden sm:inline-block text-[10px] font-mono px-2 py-0.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
                  ZERO-TRUST ACTIVE
                </span>
              </div>
              <p className="text-[11px] text-[var(--text-muted)] font-mono">
                Cyber Patrolling &amp; Digital Intelligence · {user.displayName} [{user.role}]
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {hiddenByScope > 0 && (
              <span className="text-[11px] font-mono px-2.5 py-1 rounded-lg border border-amber-500/40 bg-amber-500/10 text-amber-300">
                Case Scope Active ({hiddenByScope} unassigned hidden)
              </span>
            )}

            {user.role !== 'ANALYST' && (
              <button
                type="button"
                onClick={() => setIngestOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs px-3.5 py-2 cursor-pointer"
              >
                <PlusCircle className="w-4 h-4" /> Ingest NCRP Case
              </button>
            )}

            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle color theme"
              className="p-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] hover:border-[var(--border-strong)] cursor-pointer"
            >
              {theme === 'night' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] hover:border-red-500/50 px-3 py-2 text-xs font-semibold cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" /> Sign Out
            </button>
          </div>
        </div>

        {/* Sub-Navigation Tabs */}
        <div className="mx-auto max-w-[1440px] px-4 sm:px-6 pb-2.5 flex flex-wrap gap-1.5">
          {(
            [
              ['overview', 'Command Overview', LayoutDashboard],
              ['detail', 'Investigation Profile', Search],
              ['graph', 'Infrastructure Graph', Network],
              ['monitoring', `Monitoring (${stats.activeAlerts} alerts)`, Activity],
              ['security', 'Security & 6-MCP Sandbox', ShieldAlert],
              ['rules', 'Risk Engine & Rules', Sliders],
            ] as [ViewKey, string, React.ElementType][]
          ).map(([key, label, Icon]) => (
            <button
              key={key}
              type="button"
              onClick={() => setView(key)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition cursor-pointer ${
                view === key
                  ? 'bg-cyan-500/15 text-[var(--accent-cyan)] border border-cyan-500/40'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] border border-transparent hover:bg-[var(--bg-elevated)]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{label}</span>
            </button>
          ))}
        </div>
      </header>

      <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 sm:px-6 py-6 space-y-6">
        {toast && (
          <div
            role="status"
            className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300 flex items-center justify-between gap-2"
          >
            <span>{toast}</span>
            <button type="button" onClick={() => setToast(null)} className="font-mono underline cursor-pointer">
              Dismiss
            </button>
          </div>
        )}

        {/* VIEW: COMMAND OVERVIEW */}
        {view === 'overview' && (
          <div className="space-y-6">
            {/* KPI Summary Row */}
            <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="tactical-card rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <div className="text-xs font-semibold text-[var(--text-secondary)]">Scoped NCRP Cases</div>
                <div className="mt-2 text-3xl font-bold font-mono">{investigations.length}</div>
                <div className="mt-1 text-[11px] text-[var(--text-muted)]">
                  6-server MCP enriched · SHA-256 hashed
                </div>
              </div>

              <div className="tactical-card rounded-xl border border-red-500/30 bg-red-500/5 p-4">
                <div className="flex items-center justify-between text-xs font-semibold text-red-300">
                  <span>Critical / High Risk</span>
                  <AlertOctagon className="w-4 h-4" />
                </div>
                <div className="mt-2 text-3xl font-bold font-mono text-red-300">
                  {stats.critical + stats.high}
                </div>
                <div className="mt-1 text-[11px] text-red-200/70">
                  {stats.critical} Critical (≥75) · {stats.high} High (50–74)
                </div>
              </div>

              <div className="tactical-card rounded-xl border border-amber-500/30 bg-amber-500/5 p-4">
                <div className="flex items-center justify-between text-xs font-semibold text-amber-300">
                  <span>Pending Human Verification</span>
                  <Clock className="w-4 h-4" />
                </div>
                <div className="mt-2 text-3xl font-bold font-mono text-amber-300">{stats.pending}</div>
                <div className="mt-1 text-[11px] text-amber-200/70">
                  Mandatory officer gate before notice draft
                </div>
              </div>

              <div className="tactical-card rounded-xl border border-cyan-500/30 bg-cyan-500/5 p-4">
                <div className="flex items-center justify-between text-xs font-semibold text-[var(--accent-cyan)]">
                  <span>Monitoring Alerts</span>
                  <Activity className="w-4 h-4" />
                </div>
                <div className="mt-2 text-3xl font-bold font-mono text-[var(--accent-cyan)]">
                  {stats.activeAlerts}
                </div>
                <div className="mt-1 text-[11px] text-[var(--text-muted)]">
                  Across {monitoring.length} tracked domain(s)
                </div>
              </div>
            </section>

            {/* Filter & Consolidated Export Toolbar */}
            <section className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-[260px]">
                <div className="relative flex-1 max-w-sm">
                  <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)]" />
                  <input
                    type="search"
                    aria-label="Search investigations"
                    placeholder="Search NCRP ref, domain, UPI, or fraud type…"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] pl-9 pr-3 py-2 text-xs"
                  />
                </div>

                <select
                  aria-label="Filter by risk level"
                  value={riskFilter}
                  onChange={(e) => setRiskFilter(e.target.value)}
                  className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3 py-2 text-xs"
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
                  className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3 py-2 text-xs"
                >
                  <option value="score">Sort by Risk Score</option>
                  <option value="date">Sort by Reported Date</option>
                </select>
              </div>

              <div className="flex flex-wrap gap-2">
                <a
                  href="/api/investigations/all/report?format=csv"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] hover:border-[var(--border-strong)] px-3 py-2 text-xs font-semibold"
                >
                  <Download className="w-3.5 h-3.5" /> Export CSV
                </a>
                <a
                  href="/api/investigations/all/report?format=xlsx"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] hover:border-[var(--border-strong)] px-3 py-2 text-xs font-semibold"
                >
                  <FileSpreadsheet className="w-3.5 h-3.5" /> Export XLSX
                </a>
              </div>
            </section>

            {/* Consolidated Intelligence Table (Expected Outputs §C) */}
            <section className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 sm:p-5">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-base font-bold">Consolidated Intelligence Queue</h2>
                <span className="text-xs font-mono text-[var(--text-muted)]">
                  Showing {filteredInvestigations.length} of {investigations.length} scoped records
                </span>
              </div>

              <div className="table-wrapper" tabIndex={0} role="region" aria-label="NCRP Intelligence Table">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="text-left text-[var(--text-muted)] border-b border-[var(--border-subtle)]">
                      <th className="py-2.5 pr-3">Complaint Ref</th>
                      <th className="py-2.5 pr-3">Domain / Indicator</th>
                      <th className="py-2.5 pr-3">AI Recommended Type</th>
                      <th className="py-2.5 pr-3">Blacklist</th>
                      <th className="py-2.5 pr-3">Payment / UPI</th>
                      <th className="py-2.5 pr-3">Risk Score</th>
                      <th className="py-2.5 pr-3">Human Review</th>
                      <th className="py-2.5 text-right">Inspect</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-subtle)]">
                    {filteredInvestigations.map((inv) => {
                      const tm = inv.threatMatches[0];
                      return (
                        <tr
                          key={inv.indicator.indicatorId}
                          className="hover:bg-[var(--bg-elevated)]/60 transition"
                        >
                          <td className="py-3 pr-3 font-mono whitespace-nowrap">
                            <div className="font-bold text-[var(--accent-cyan)]">
                              {inv.complaint.ncrpReference}
                            </div>
                            <div className="text-[10px] text-[var(--text-muted)]">
                              {inv.complaint.reportedDate}
                            </div>
                          </td>
                          <td className="py-3 pr-3">
                            <div className="font-mono font-semibold">{inv.domainIntel.domain}</div>
                            <div className="text-[10px] text-[var(--text-muted)]">
                              {inv.domainIntel.resolvedIps[0] ?? 'N/A'} · {inv.domainIntel.asn}
                            </div>
                          </td>
                          <td className="py-3 pr-3">
                            <div>{inv.riskAssessment.recommendedCategory}</div>
                            <div className="text-[10px] text-[var(--text-muted)]">
                              Conf: {Math.round(inv.riskAssessment.aiConfidence * 100)}%
                            </div>
                          </td>
                          <td className="py-3 pr-3 whitespace-nowrap font-mono">
                            <span
                              className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                                tm?.matchStatus === 'Confirmed Blacklisted'
                                  ? 'bg-red-500/20 text-red-300'
                                  : tm?.matchStatus === 'Reported' || tm?.matchStatus === 'Suspected'
                                  ? 'bg-amber-500/20 text-amber-300'
                                  : 'bg-slate-700/60 text-slate-300'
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
                              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded font-mono font-bold ${
                                inv.riskAssessment.riskLevel === 'Critical'
                                  ? 'bg-red-500/20 text-red-300'
                                  : inv.riskAssessment.riskLevel === 'High'
                                  ? 'bg-amber-500/20 text-amber-300'
                                  : inv.riskAssessment.riskLevel === 'Medium'
                                  ? 'bg-cyan-500/20 text-cyan-300'
                                  : 'bg-emerald-500/20 text-emerald-300'
                              }`}
                            >
                              {inv.riskAssessment.overallScore}/100 ({inv.riskAssessment.riskLevel})
                            </span>
                          </td>
                          <td className="py-3 pr-3 whitespace-nowrap">
                            <span className="inline-flex items-center gap-1 text-xs">
                              {inv.review.decision === 'Confirmed' ? (
                                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                              ) : (
                                <Clock className="w-3.5 h-3.5 text-amber-400" />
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
                              className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/40 bg-cyan-500/10 hover:bg-cyan-500/20 px-2.5 py-1.5 text-xs font-semibold text-[var(--accent-cyan)] cursor-pointer"
                            >
                              Open <ChevronRight className="w-3.5 h-3.5" />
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

        {/* VIEW: INVESTIGATION PROFILE */}
        {view === 'detail' && selectedBundle && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="case-switcher" className="text-xs font-semibold text-[var(--text-secondary)]">
                Active Investigation:
              </label>
              <select
                id="case-switcher"
                value={selectedBundle.indicator.indicatorId}
                onChange={(e) => setSelectedId(e.target.value)}
                className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-mono"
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

        {/* VIEW: INFRASTRUCTURE GRAPH */}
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

        {/* VIEW: SECURITY & 6-MCP SANDBOX */}
        {view === 'security' && <SecurityConsole csrfToken={csrfToken} />}

        {/* VIEW: CONFIGURABLE RISK RULES */}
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
        onIngested={(newItems, summary) => {
          if (newItems.length > 0) {
            setInvestigations((prev) => [...newItems, ...prev]);
            setSelectedId(newItems[0].indicator.indicatorId);
            setView('detail');
          }
          setToast(summary);
          loadWorkspace();
        }}
      />
    </div>
  );
}
