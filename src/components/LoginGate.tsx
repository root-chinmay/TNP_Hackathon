'use client';

import React, { useState } from 'react';
import {
  Shield,
  Lock,
  Eye,
  EyeOff,
  AlertTriangle,
  KeyRound,
  Cpu,
  FileCheck2,
  Network,
} from 'lucide-react';
import type { UserRole } from '@/lib/types';

export interface AuthUser {
  userId: string;
  username: string;
  displayName: string;
  badgeNumber: string;
  role: UserRole;
  assignedCases: string[];
}

interface LoginGateProps {
  onAuthenticated: (user: AuthUser, csrfToken: string) => void;
}

const DEMO_ACCOUNTS: {
  role: UserRole;
  title: string;
  username: string;
  password: string;
  scope: string;
  summary: string;
}[] = [
  {
    role: 'ADMIN',
    title: 'Cyber Wing Admin',
    username: 'admin',
    password: 'CyberAdmin#2026!',
    scope: 'ALL CASES · RULES & SECURITY',
    summary: 'Full access: manage risk weights, blacklists, audit logs, verification, & notices.',
  },
  {
    role: 'OFFICER',
    title: 'Cyber Patrolling Officer',
    username: 'officer.sharma',
    password: 'PatrolOfficer#2026!',
    scope: 'ALL CASES · VERIFICATION & NOTICES',
    summary: 'Ingest NCRP batches, run MCP agents, verify classifications, & draft Sec 79(3)(b) notices.',
  },
  {
    role: 'ANALYST',
    title: 'Intel Analyst (Case-Scoped)',
    username: 'analyst.verma',
    password: 'IntelAnalyst#2026!',
    scope: 'SCOPED (4 OF 6 CASES)',
    summary: 'Restricted case-level RBAC: cannot view unassigned cases, alter rules, or approve notices.',
  },
];

export default function LoginGate({ onAuthenticated }: LoginGateProps) {
  const [username, setUsername] = useState('officer.sharma');
  const [password, setPassword] = useState('PatrolOfficer#2026!');
  const [showPass, setShowPass] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || data.detail || 'Authentication failed');
        setLoading(false);
        return;
      }
      onAuthenticated(data.user, data.csrfToken);
    } catch {
      setError('Network error communicating with authentication service');
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen cyber-grid-bg flex flex-col justify-center px-4 py-10">
      <div className="mx-auto w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left: Sovereign Security Architecture Brief */}
        <section className="lg:col-span-7 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/95 p-6 sm:p-8 flex flex-col justify-between shadow-2xl">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-mono font-semibold text-[var(--accent-cyan)]">
              <Shield className="w-3.5 h-3.5" aria-hidden="true" />
              CYBER CRIME WING · ZERO-TRUST INTELLIGENCE WORKBENCH
            </div>
            <h1 className="mt-4 text-3xl sm:text-4xl font-bold tracking-tight">
              NCRP Sentinel
            </h1>
            <p className="mt-2 text-sm sm:text-base text-[var(--text-secondary)] max-w-xl">
              Agentic AI for Cyber Patrolling &amp; Digital Intelligence. Built around a 6-server bounded MCP ecosystem, deterministic weighted risk scoring, mandatory human verification, and defense-in-depth security controls.
            </p>

            <div className="mt-6 grid grid-cols-1 sm:grid-cols-2 gap-3">
              {[
                {
                  icon: Lock,
                  title: 'Cryptographic Session & RBAC',
                  desc: 'Scrypt KDF, HMAC-SHA256 cookies, Fetch Metadata isolation, CSRF tokens, & case-level scoping.',
                },
                {
                  icon: Network,
                  title: 'SSRF & Egress Firewall',
                  desc: 'Blocks private RFC1918 IPs, loopback, cloud metadata (169.254.169.254), & DNS rebinding.',
                },
                {
                  icon: Cpu,
                  title: 'Prompt Injection Quarantine',
                  desc: 'Untrusted webpage & complaint text is sanitized and isolated from agent tool execution.',
                },
                {
                  icon: FileCheck2,
                  title: 'Tamper-Evident SHA-256 Chain',
                  desc: 'Append-only hash-chained audit logs & SHA-256 evidence manifests for Section 79(3)(b).',
                },
              ].map((item) => (
                <div
                  key={item.title}
                  className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-3.5"
                >
                  <div className="flex items-center gap-2 text-xs font-semibold text-[var(--accent-cyan)]">
                    <item.icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>{item.title}</span>
                  </div>
                  <p className="mt-1.5 text-xs text-[var(--text-secondary)] leading-relaxed">
                    {item.desc}
                  </p>
                </div>
              ))}
            </div>
          </div>

          <div className="mt-6 pt-5 border-t border-[var(--border-subtle)]">
            <p className="text-xs font-mono uppercase tracking-wider text-[var(--text-muted)] mb-2.5">
              Quick-Fill Role Presets (Verify Backend RBAC &amp; Case Isolation)
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {DEMO_ACCOUNTS.map((acc) => {
                const selected = username === acc.username;
                return (
                  <button
                    key={acc.username}
                    type="button"
                    onClick={() => {
                      setUsername(acc.username);
                      setPassword(acc.password);
                      setError(null);
                    }}
                    className={`text-left rounded-xl border p-3 transition cursor-pointer ${
                      selected
                        ? 'border-[var(--accent-cyan)] bg-cyan-500/10'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)] hover:border-[var(--border-strong)]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className="text-xs font-bold">{acc.title}</span>
                      <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[var(--bg-inset)] text-[var(--accent-cyan)]">
                        {acc.role}
                      </span>
                    </div>
                    <div className="mt-1 text-[11px] font-mono text-[var(--text-muted)]">
                      {acc.scope}
                    </div>
                    <p className="mt-1 text-[11px] text-[var(--text-secondary)] leading-snug">
                      {acc.summary}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>
        </section>

        {/* Right: Hardened Sign-In Form */}
        <section className="lg:col-span-5 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-6 sm:p-8 flex flex-col justify-center shadow-2xl">
          <div className="flex items-center gap-3 mb-6">
            <div className="w-11 h-11 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-[var(--accent-cyan)]">
              <KeyRound className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-xl font-bold">Officer Authentication</h2>
              <p className="text-xs text-[var(--text-secondary)]">
                5-attempt brute-force lockout · Signed HttpOnly session
              </p>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="login-username" className="block text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)] mb-1.5">
                Officer Username
              </label>
              <input
                id="login-username"
                name="username"
                type="text"
                autoComplete="username"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3.5 py-2.5 text-sm font-mono min-h-[44px]"
              />
            </div>

            <div>
              <label htmlFor="login-password" className="block text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)] mb-1.5">
                Passphrase
              </label>
              <div className="relative">
                <input
                  id="login-password"
                  name="password"
                  type={showPass ? 'text' : 'password'}
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3.5 py-2.5 pr-11 text-sm font-mono min-h-[44px]"
                />
                <button
                  type="button"
                  aria-pressed={showPass}
                  aria-label={showPass ? 'Hide password' : 'Show password'}
                  onClick={() => setShowPass((v) => !v)}
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-2 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {error && (
              <div
                role="alert"
                className="rounded-lg border border-red-500/40 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-300 flex items-start gap-2"
              >
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" aria-hidden="true" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-bold text-sm py-3 px-4 transition cursor-pointer min-h-[46px]"
            >
              {loading ? 'Verifying Credentials…' : 'Authenticate & Enter Command Center'}
            </button>
          </form>

          <p className="mt-5 text-[11px] text-[var(--text-muted)] leading-relaxed">
            All actions inside this terminal are recorded in an immutable SHA-256 hash-chained audit ledger. Automated AI risk outputs are decision-support recommendations only and never execute enforcement actions without authorised officer confirmation.
          </p>
        </section>
      </div>
    </div>
  );
}
