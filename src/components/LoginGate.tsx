'use client';

import React, { useState } from 'react';
import {
  Lock,
  Eye,
  EyeOff,
  AlertTriangle,
  KeyRound,
  Cpu,
  FileCheck2,
  Network,
  ShieldCheck,
} from 'lucide-react';
import type { UserRole } from '@/lib/types';
import PoliceEmblem from './PoliceEmblem';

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
    title: 'DCP Cyber Wing Admin',
    username: 'admin',
    password: 'CyberAdmin#2026!',
    scope: 'ALL CASES · POLICY & AUDIT',
    summary: 'Full command: manage risk rules, blacklists, audit ledger, verification, & notices.',
  },
  {
    role: 'OFFICER',
    title: 'Cyber Patrolling Officer',
    username: 'officer.sharma',
    password: 'PatrolOfficer#2026!',
    scope: 'ALL CASES · REVIEW & NOTICE',
    summary: 'Ingest NCRP batches, run MCP agents, verify classifications, & draft Sec 79(3)(b) notices.',
  },
  {
    role: 'ANALYST',
    title: 'Intel Analyst (Case-Scoped)',
    username: 'analyst.verma',
    password: 'IntelAnalyst#2026!',
    scope: 'SCOPED (4 OF 6 CASES)',
    summary: 'Restricted case-level RBAC: cannot view unassigned cases, alter rules, or issue notices.',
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
    <div className="min-h-screen flex flex-col bg-[var(--bg-canvas)]">
      {/* Official Law Enforcement Top Classification Strip */}
      <div className="bg-[var(--bg-masthead-strip)] text-[var(--text-muted-masthead)] text-[11px] font-mono tracking-wider py-1.5 px-4 text-center border-b border-[#C99A3B]/40">
        RESTRICTED OFFICIAL WORKBENCH · CYBER CRIME WING · NATIONAL CYBER CRIME REPORTING PORTAL (NCRP)
      </div>

      {/* Formal Police Masthead */}
      <header className="bg-[var(--bg-masthead)] text-[var(--text-on-masthead)] border-b-2 border-[#C99A3B] px-6 py-4 shadow-sm">
        <div className="mx-auto max-w-6xl flex items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <PoliceEmblem className="w-11 h-11 shrink-0" />
            <div>
              <div className="text-[11px] font-mono uppercase tracking-widest text-[#E5C16C]">
                Department of Police · Cyber Crime Investigation Division
              </div>
              <h1 className="text-lg sm:text-xl font-bold tracking-tight">
                NCRP Sentinel — Digital Intelligence &amp; Patrolling Portal
              </h1>
            </div>
          </div>
          <div className="hidden md:flex items-center gap-2 rounded border border-[#C99A3B]/40 bg-white/5 px-3 py-1.5 text-xs font-mono text-[#E5C16C]">
            <ShieldCheck className="w-4 h-4" aria-hidden="true" />
            <span>ZERO-TRUST SECURITY ENFORCED</span>
          </div>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center px-4 py-8">
        <div className="mx-auto w-full max-w-6xl grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
          {/* Left: Official System Architecture & Security Controls Brief */}
          <section className="lg:col-span-7 official-panel p-6 sm:p-7 flex flex-col justify-between">
            <div>
              <div className="inline-flex items-center gap-2 rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2.5 py-1 text-[11px] font-mono font-semibold text-[var(--text-secondary)]">
                SYSTEM DESIGN &amp; MCP ADDENDUM COMPLIANT
              </div>
              <h2 className="mt-3 text-2xl font-bold tracking-tight text-[var(--text-primary)]">
                Authorised Cyber Patrolling &amp; Evidence Command
              </h2>
              <p className="mt-2 text-sm text-[var(--text-secondary)] leading-relaxed">
                Automated ingestion of daily NCRP cybercrime complaints, bounded 6-server MCP intelligence enrichment, deterministic weighted risk scoring, mandatory officer verification, and Section 79(3)(b) draft notice generation.
              </p>

              <div className="mt-5 grid grid-cols-1 sm:grid-cols-2 gap-3">
                {[
                  {
                    icon: Lock,
                    title: 'Session & RBAC Enforcement',
                    desc: 'Salted scrypt credentials, HMAC-SHA256 HttpOnly cookies, Fetch Metadata isolation, CSRF tokens, & case-level scoping.',
                  },
                  {
                    icon: Network,
                    title: 'SSRF & Egress Firewall',
                    desc: 'Blocks loopback, RFC 1918 private IPs, cloud metadata (169.254.169.254), and DNS rebinding redirects.',
                  },
                  {
                    icon: Cpu,
                    title: 'Prompt Injection Quarantine',
                    desc: 'Untrusted webpage HTML and complaint narratives are sanitized and isolated from agent tool execution.',
                  },
                  {
                    icon: FileCheck2,
                    title: 'SHA-256 Chain of Custody',
                    desc: 'Tamper-evident hash-chained audit ledger and SHA-256 evidence manifests for statutory notices.',
                  },
                ].map((item) => (
                  <div
                    key={item.title}
                    className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3.5"
                  >
                    <div className="flex items-center gap-2 text-xs font-bold text-[var(--police-navy)]">
                      <item.icon className="w-4 h-4 shrink-0 text-[#B48327]" aria-hidden="true" />
                      <span>{item.title}</span>
                    </div>
                    <p className="mt-1 text-xs text-[var(--text-secondary)] leading-relaxed">
                      {item.desc}
                    </p>
                  </div>
                ))}
              </div>
            </div>

            <div className="mt-6 pt-5 border-t border-[var(--border-subtle)]">
              <p className="text-[11px] font-mono uppercase tracking-wider text-[var(--text-muted)] mb-2.5">
                Authorised Officer Role Presets (Verify Backend RBAC &amp; Case Isolation)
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
                      className={`text-left rounded-md border p-3 transition cursor-pointer ${
                        selected
                          ? 'border-[var(--police-navy)] bg-[var(--status-medium-bg)] ring-1 ring-[var(--police-navy)]'
                          : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)] hover:border-[var(--border-strong)]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-xs font-bold text-[var(--text-primary)]">{acc.title}</span>
                        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[var(--bg-masthead)] text-[#E5C16C]">
                          {acc.role}
                        </span>
                      </div>
                      <div className="mt-1 text-[10px] font-mono text-[var(--text-muted)]">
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

          {/* Right: Officer Sign-In Panel */}
          <section className="lg:col-span-5 official-panel p-6 sm:p-8 flex flex-col justify-center">
            <div className="flex items-center gap-3 pb-4 border-b border-[var(--border-subtle)] mb-5">
              <div className="w-10 h-10 rounded-md bg-[var(--bg-masthead)] text-[#E5C16C] flex items-center justify-center border border-[#C99A3B]/50">
                <KeyRound className="w-5 h-5" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-lg font-bold text-[var(--text-primary)]">Officer Sign-In</h2>
                <p className="text-xs text-[var(--text-muted)]">
                  5-attempt brute-force lockout · Signed HttpOnly session
                </p>
              </div>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label htmlFor="login-username" className="block text-xs font-bold uppercase tracking-wider text-[var(--text-secondary)] mb-1.5">
                  Officer ID / Username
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
                  className="w-full rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm font-mono min-h-[44px]"
                />
              </div>

              <div>
                <label htmlFor="login-password" className="block text-xs font-bold uppercase tracking-wider text-[var(--text-secondary)] mb-1.5">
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
                    className="w-full rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3.5 py-2.5 pr-11 text-sm font-mono min-h-[44px]"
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
                  className="rounded-md border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--status-critical-text)] flex items-start gap-2"
                >
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{error}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full rounded-md bg-[var(--police-navy)] hover:bg-[var(--police-navy-hover)] disabled:opacity-60 text-white font-bold text-sm py-3 px-4 transition cursor-pointer min-h-[46px] border-b-2 border-[#C99A3B]"
              >
                {loading ? 'Verifying Officer Credentials…' : 'Authenticate & Access Portal'}
              </button>
            </form>

            <div className="mt-5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3 text-[11px] text-[var(--text-muted)] leading-relaxed">
              <strong>Statutory Governance Notice:</strong> Every action in this portal is logged in a SHA-256 hash-chained audit ledger. Automated risk classifications serve strictly as investigative recommendations until verified by an authorised Cyber Patrolling Officer.
            </div>
          </section>
        </div>
      </main>
    </div>
  );
}
