'use client';

import React, { useCallback, useState } from 'react';
import { Activity, Bell, Check, Sliders, Lock, Plus, RefreshCw } from 'lucide-react';
import type { MonitoringRecord, RiskConfig, UserRole } from '@/lib/types';
import StatusBanner from './StatusBanner';

interface MonitoringPanelProps {
  monitors: MonitoringRecord[];
  csrfToken: string;
  userRole: UserRole;
  onRefresh: () => void;
}

export function MonitoringPanel({
  monitors,
  csrfToken,
  userRole,
  onRefresh,
}: MonitoringPanelProps) {
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ text: string; id: number } | null>(null);
  const [err, setErr] = useState<{ text: string; id: number } | null>(null);
  const clearMsg = useCallback(() => setMsg(null), []);
  const clearErr = useCallback(() => setErr(null), []);

  async function runSweep() {
    setBusy(true);
    setMsg(null);
    setErr(null);
    const res = await fetch('/api/monitoring', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-csrf-token': csrfToken },
      body: JSON.stringify({ action: 'sweep' }),
    });
    const data = await res.json();
    setBusy(false);
    if (res.ok) {
      setMsg({ text: `Agent 8 sweep finished across ${data.monitors.length} monitored domain(s).`, id: Date.now() });
      onRefresh();
    } else {
      setErr({ text: data.detail || data.error || 'Sweep failed', id: Date.now() });
    }
  }

  async function ackAlert(alertId: string) {
    await fetch('/api/monitoring', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-csrf-token': csrfToken },
      body: JSON.stringify({ action: 'acknowledge', alertId }),
    });
    onRefresh();
  }

  return (
    <div className="space-y-5">
      <div className="official-panel p-5 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-bold uppercase tracking-wider flex items-center gap-2">
            <Activity className="w-4 h-4 text-[var(--police-navy)]" /> Agent 8 — Periodic Monitoring &amp; Change Detection
          </h3>
          <p className="text-xs text-[var(--text-secondary)]">
            Periodically compares current DNS, IP, SSL, HTTP status, and payment identifiers against preserved historical snapshots.
          </p>
        </div>
        {userRole !== 'ANALYST' && (
          <button
            type="button"
            disabled={busy}
            onClick={runSweep}
            className="inline-flex items-center gap-1.5 rounded bg-[var(--police-navy)] hover:bg-[var(--police-navy-hover)] text-white font-bold text-xs px-4 py-2 cursor-pointer disabled:opacity-60 border-b-2 border-[#C99A3B]"
          >
            <RefreshCw className="w-3.5 h-3.5" /> {busy ? 'Sweeping…' : 'Run Monitoring Sweep Now'}
          </button>
        )}
      </div>

      <StatusBanner message={msg?.text ?? null} triggerId={msg?.id} variant="success" onDismiss={clearMsg} />
      <StatusBanner message={err?.text ?? null} triggerId={err?.id} variant="error" onDismiss={clearErr} />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {monitors.map((m) => (
          <div key={m.monitorId} className="official-panel p-5 space-y-3">
            <div className="flex items-center justify-between border-b border-[var(--border-subtle)] pb-2.5">
              <div>
                <div className="font-mono font-bold text-sm text-[var(--police-navy)]">{m.domain}</div>
                <div className="text-[11px] text-[var(--text-muted)] font-mono">
                  {m.monitorId} · Interval: {m.intervalHours}h · Last Checked: {m.lastChecked.slice(0, 19)}
                </div>
              </div>
              <span className="text-[11px] font-mono px-2 py-0.5 rounded border border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] text-[var(--status-ok-text)] font-semibold">
                ACTIVE
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
              <div className="rounded bg-[var(--bg-elevated)] p-2.5 border border-[var(--border-subtle)]">
                <div className="text-[var(--text-muted)]">Previous Snapshot</div>
                <div>IP: {m.previousSnapshot.ip}</div>
                <div>HTTP: {m.previousSnapshot.httpStatus ?? 'N/A'}</div>
                <div>Pay: {m.previousSnapshot.paymentIdentifiers.join(', ') || 'None'}</div>
              </div>
              <div className="rounded bg-[var(--bg-elevated)] p-2.5 border border-[var(--border-subtle)]">
                <div className="text-[var(--text-muted)]">Current Snapshot</div>
                <div>IP: {m.currentSnapshot.ip}</div>
                <div>HTTP: {m.currentSnapshot.httpStatus ?? 'N/A'}</div>
                <div>Pay: {m.currentSnapshot.paymentIdentifiers.join(', ') || 'None'}</div>
              </div>
            </div>

            <div className="space-y-2">
              <div className="text-xs font-bold flex items-center gap-1.5">
                <Bell className="w-3.5 h-3.5 text-[var(--status-high-text)]" /> Material Change Alerts ({m.alerts.length})
              </div>
              {m.alerts.length === 0 ? (
                <div className="text-xs text-[var(--text-muted)]">No material drift detected.</div>
              ) : (
                m.alerts.map((al) => (
                  <div
                    key={al.alertId}
                    className={`rounded border p-2.5 text-xs flex items-start justify-between gap-2 ${
                      al.acknowledged
                        ? 'border-[var(--border-subtle)] bg-[var(--bg-elevated)] opacity-60'
                        : 'border-[var(--status-high-border)] bg-[var(--status-high-bg)]'
                    }`}
                  >
                    <div>
                      <div className="font-bold text-[var(--status-high-text)]">{al.changeType}</div>
                      <div className="text-[var(--text-secondary)]">{al.summary}</div>
                      <div className="font-mono text-[10px] text-[var(--text-muted)] mt-0.5">
                        {al.previousValue} → {al.currentValue}
                      </div>
                    </div>
                    {!al.acknowledged && userRole !== 'ANALYST' && (
                      <button
                        type="button"
                        onClick={() => ackAlert(al.alertId)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[11px] cursor-pointer shrink-0 font-semibold"
                      >
                        <Check className="w-3 h-3" /> Ack
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

interface RulesConfigPanelProps {
  config: RiskConfig;
  blacklistedDomains: string[];
  userRole: UserRole;
  csrfToken: string;
  onSaved: () => void;
}

export function RulesConfigPanel({
  config,
  blacklistedDomains,
  userRole,
  csrfToken,
  onSaved,
}: RulesConfigPanelProps) {
  const [cw, setCw] = useState(config.componentWeights);
  const [rules, setRules] = useState(config.rules);
  const [newBlacklist, setNewBlacklist] = useState('');
  const [newCategory, setNewCategory] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ text: string; id: number } | null>(null);
  const [err, setErr] = useState<{ text: string; id: number } | null>(null);
  const clearRuleMsg = useCallback(() => setMsg(null), []);
  const clearRuleErr = useCallback(() => setErr(null), []);

  const isAdmin = userRole === 'ADMIN';
  const sum = Number((cw.D + cw.W + cw.P + cw.T + cw.H).toFixed(2));

  async function saveRules(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setMsg(null);
    setErr(null);

    const res = await fetch('/api/rules', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', 'x-csrf-token': csrfToken },
      body: JSON.stringify({
        componentWeights: cw,
        rules,
        newBlacklistDomain: newBlacklist.trim() || undefined,
        newCustomCategory: newCategory.trim() || undefined,
      }),
    });
    const data = await res.json();
    setBusy(false);
    if (!res.ok) {
      setErr({ text: data.detail || data.error || 'Failed to save rules', id: Date.now() });
    } else {
      setNewBlacklist('');
      setNewCategory('');
      setMsg({ text: `Saved rule set ${data.riskConfig.version} and recalculated all scoped investigations.`, id: Date.now() });
      onSaved();
    }
  }

  return (
    <form onSubmit={saveRules} className="space-y-5">
      <div className="official-panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-2.5">
          <div>
            <h3 className="text-sm font-bold uppercase tracking-wider flex items-center gap-2">
              <Sliders className="w-4 h-4 text-[var(--police-navy)]" /> Configurable Deterministic Risk Engine ({config.version})
            </h3>
            <p className="text-xs text-[var(--text-secondary)]">
              Versioned scoring criteria, red-flag weights, and authorised blacklist sources (Key Condition §D).
            </p>
          </div>
          {!isAdmin && (
            <span className="inline-flex items-center gap-1.5 text-xs font-mono px-2.5 py-1 rounded border border-[var(--status-high-border)] bg-[var(--status-high-bg)] text-[var(--status-high-text)]">
              <Lock className="w-3.5 h-3.5" /> Read-Only (Requires ADMIN Role)
            </span>
          )}
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          {(['D', 'W', 'P', 'T', 'H'] as const).map((k) => (
            <div key={k} className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3">
              <label htmlFor={`weight-${k}`} className="block text-[11px] font-mono text-[var(--text-muted)]">
                Weight {k}
              </label>
              <input
                id={`weight-${k}`}
                type="number"
                step="0.05"
                min="0"
                max="1"
                disabled={!isAdmin}
                value={cw[k]}
                onChange={(e) => setCw({ ...cw, [k]: Number(e.target.value) })}
                className="mt-1 w-full rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1 text-sm font-mono"
              />
            </div>
          ))}
        </div>
        <div className={`text-xs font-mono font-semibold ${Math.abs(sum - 1) <= 0.02 ? 'text-[var(--status-ok-text)]' : 'text-[var(--status-critical-text)]'}`}>
          Weight Sum: {sum.toFixed(2)} (must equal 1.00)
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div>
            <label htmlFor="new-bl" className="block text-xs font-semibold text-[var(--text-secondary)] mb-1">
              Add Domain to Internal Blacklist
            </label>
            <input
              id="new-bl"
              disabled={!isAdmin}
              placeholder="e.g. fake-upi-kyc.top"
              value={newBlacklist}
              onChange={(e) => setNewBlacklist(e.target.value)}
              className="w-full rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-xs font-mono"
            />
          </div>
          <div>
            <label htmlFor="new-cat" className="block text-xs font-semibold text-[var(--text-secondary)] mb-1">
              Register Custom Fraud Category
            </label>
            <input
              id="new-cat"
              disabled={!isAdmin}
              placeholder="e.g. Fake AI Voice Deepfake Extortion"
              value={newCategory}
              onChange={(e) => setNewCategory(e.target.value)}
              className="w-full rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-xs"
            />
          </div>
        </div>

        <div className="table-wrapper max-h-72">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left text-[var(--text-muted)] border-b border-[var(--border-subtle)]">
                <th className="py-2 pr-3">Enabled</th>
                <th className="py-2 pr-3">Category</th>
                <th className="py-2 pr-3">Red-Flag Criterion</th>
                <th className="py-2">Weight</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {rules.map((r, idx) => (
                <tr key={r.id}>
                  <td className="py-2 pr-3">
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={r.enabled}
                      onChange={(e) => {
                        const copy = [...rules];
                        copy[idx] = { ...r, enabled: e.target.checked };
                        setRules(copy);
                      }}
                    />
                  </td>
                  <td className="py-2 pr-3 font-mono">{r.category}</td>
                  <td className="py-2 pr-3">{r.label}</td>
                  <td className="py-2">
                    <input
                      type="number"
                      min={1}
                      max={100}
                      disabled={!isAdmin}
                      value={r.weight}
                      onChange={(e) => {
                        const copy = [...rules];
                        copy[idx] = { ...r, weight: Number(e.target.value) };
                        setRules(copy);
                      }}
                      className="w-16 rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1 font-mono"
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <StatusBanner message={msg?.text ?? null} triggerId={msg?.id} variant="success" onDismiss={clearRuleMsg} />
        <StatusBanner message={err?.text ?? null} triggerId={err?.id} variant="error" onDismiss={clearRuleErr} />

        {isAdmin && (
          <button
            type="submit"
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded bg-[var(--police-navy)] hover:bg-[var(--police-navy-hover)] text-white font-bold text-xs px-4 py-2.5 cursor-pointer border-b-2 border-[#C99A3B]"
          >
            <Plus className="w-3.5 h-3.5" /> {busy ? 'Recalculating…' : 'Save Rules & Recalculate Scores'}
          </button>
        )}
      </div>

      <div className="official-panel p-5 space-y-2">
        <div className="text-xs font-bold uppercase tracking-wider text-[var(--text-muted)]">
          Internal Blacklist Registry ({blacklistedDomains.length} domains)
        </div>
        <div className="flex flex-wrap gap-2">
          {blacklistedDomains.map((d) => (
            <span key={d} className="text-xs font-mono px-2.5 py-1 rounded border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] text-[var(--status-critical-text)]">
              {d}
            </span>
          ))}
        </div>
      </div>
    </form>
  );
}
