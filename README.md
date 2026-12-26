# NCRP Sentinel — Agentic AI for Cyber Patrolling & Digital Intelligence

A security-hardened, full-stack Cyber Crime Wing intelligence platform built from the **Agentic AI for Cyber Patrolling & Digital Intelligence** technical architecture and MCP Ecosystem Addendum.

## Implemented Architecture & Capabilities

1. **Defense-in-Depth Security Layer (`src/lib/security/`)**
   - **Cryptographic Sessions & Password Hashing**: Memory-hard `scrypt` per-user salted password hashing, HMAC-SHA256 signed `HttpOnly` (`__Host-` in production) session cookies with `timingSafeEqual` verification, and 5-attempt brute-force lockout + sliding-window rate limiting.
   - **Backend-Enforced RBAC & Case-Level Authorization**: Enforces `ADMIN`, `OFFICER`, and `ANALYST` permissions plus case-level scoping on every API route to prevent cross-case data leakage.
   - **Anti-CSRF & Fetch Metadata Isolation**: Validates `Sec-Fetch-Site`, `Origin`, and session-bound `X-CSRF-Token` headers before processing state-mutating requests.
   - **SSRF & Network Egress Firewall (`ssrf.ts`)**: Blocks `file://`, `javascript://`, userinfo URLs, obfuscated hex/decimal IPs, loopback, RFC 1918 private networks, and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`), and re-validates every redirect hop against DNS rebinding.
   - **Prompt Injection Firewall & Content Sanitizer (`sanitizer.ts`)**: Quarantines instruction-override attempts and XSS payloads in untrusted complaint narratives or fetched HTML; neutralizes CSV formula injection (`CWE-1236`) on exports.
   - **Tamper-Evident Audit Ledger & Evidence Integrity (`crypto.ts`)**: Every action is linked in a `SHA-256` hash chain (`GENESIS -> ... -> HEAD`) with one-click cryptographic verification; all evidence artifacts carry `SHA-256` digests.
   - **HTTP Security Headers (`next.config.ts`)**: Strict CSP (`object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`), HSTS, COOP, CORP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Permissions-Policy`, and `Clear-Site-Data` on logout.

2. **6-Server Bounded MCP Ecosystem & 8-Agent Orchestrator (`src/lib/engines/mcpAgents.ts`)**
   - Bounded tools with strict Zod schema contracts and allowlists across: **Domain Intelligence MCP**, **Website Intelligence MCP**, **Threat Intelligence MCP**, **Payment Intelligence MCP**, **Case Intelligence MCP**, and **Evidence MCP**.
   - Hybrid deterministic workflow coordinating Complaint Analysis, Domain, Website, Threat, Payment, Infrastructure Correlation, Risk Assessment, and Monitoring agents.

3. **NCRP Ingestion, Extraction, Risk Scoring & Reporting**
   - Safe `.csv` & `.xlsx` ingestion (`ncrpParser.ts`) with magic-byte verification, deduplication, and source-offset indicator extraction (`extractor.ts`) including Levenshtein & Unicode-confusable look-alike detection.
   - Exact deterministic weighted formulas (`riskEngine.ts`):
     - Payment score: $P = \min(100, \sum w_i f_i)$
     - Overall website score: $R = 0.20D + 0.25W + 0.25P + 0.20T + 0.10H$
   - Interactive Infrastructure Relationship Graph, Mandatory Human Verification Gate, Section 79(3)(b) Draft Notice export (`.pdf`, `.docx`), Self-Contained Offline HTML Intelligence Report, and CSV/XLSX consolidated exports.

## Verification Roles (Demo Presets)

| Role | Username | Password | Scope |
| :--- | :--- | :--- | :--- |
| `ADMIN` | `admin` | `CyberAdmin#2026!` | Full system, risk rules, blacklists, & audit |
| `OFFICER` | `officer.sharma` | `PatrolOfficer#2026!` | Ingestion, agents, human verification, & notices |
| `ANALYST` | `analyst.verma` | `IntelAnalyst#2026!` | Case-scoped read & remarks (4 of 6 cases) |

## Local Development & Vercel Deployment

```bash
npm install
npm run dev
```

For production deployment on **Vercel**, connect this repository directly—zero external database setup is required out-of-the-box, and you can optionally configure `SESSION_SECRET` (32+ random characters) in Vercel Environment Variables.
