import crypto from 'node:crypto';
import type { AuditLogEntry, SessionPayload } from '../types';

/**
 * Cryptographic helper module.
 * - Password hashing uses Node's built-in scrypt (memory-hard) with 16-byte random salt.
 * - Session signing uses HMAC-SHA256 with timingSafeEqual verification.
 * - Evidence & audit integrity use SHA-256 hash chaining.
 */

const EPHEMERAL_FALLBACK_KEY = crypto.randomBytes(32).toString('hex');

function getSessionSecret(): string {
  // Prefer configured secret; fall back to process-scoped key (or deterministic dev secret in non-prod)
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 32) {
    return process.env.SESSION_SECRET;
  }
  if (process.env.NODE_ENV !== 'production') {
    return 'dev-local-ncrp-sentinel-hmac-key-2026-change-in-prod';
  }
  return EPHEMERAL_FALLBACK_KEY;
}

export function hashPassword(password: string, existingSalt?: string): string {
  const salt = existingSalt ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt}$${derived.toString('hex')}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hexDigest] = parts;
  if (!salt || !hexDigest) return false;
  const candidate = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  const expected = Buffer.from(hexDigest, 'hex');
  if (candidate.length !== expected.length) return false;
  return crypto.timingSafeEqual(candidate, expected);
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function generateCsrfToken(): string {
  return crypto.randomBytes(24).toString('base64url');
}

export function signSessionToken(payload: SessionPayload): string {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifySessionToken(token: string | undefined | null): SessionPayload | null {
  if (!token || typeof token !== 'string') return null;
  const dotIndex = token.indexOf('.');
  if (dotIndex <= 0) return null;
  const encoded = token.slice(0, dotIndex);
  const sig = token.slice(dotIndex + 1);
  if (!encoded || !sig) return null;

  const expectedSig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(encoded)
    .digest('base64url');

  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expBuf)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SessionPayload;
    if (!parsed || typeof parsed.exp !== 'number' || Date.now() > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function timingSafeEqualStr(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function computeAuditEntryHash(
  entry: Omit<AuditLogEntry, 'entryHash'>
): string {
  const canonical = JSON.stringify({
    seq: entry.seq,
    id: entry.id,
    timestamp: entry.timestamp,
    userId: entry.userId,
    username: entry.username,
    role: entry.role,
    action: entry.action,
    target: entry.target,
    details: entry.details,
    severity: entry.severity,
    prevHash: entry.prevHash,
  });
  return sha256Hex(canonical);
}

export function verifyAuditChain(entries: AuditLogEntry[]): {
  valid: boolean;
  checkedCount: number;
  brokenAtSeq: number | null;
} {
  const sorted = [...entries].sort((a, b) => a.seq - b.seq);
  let expectedPrev = 'GENESIS_00000000000000000000000000000000';
  for (const entry of sorted) {
    if (entry.prevHash !== expectedPrev) {
      return { valid: false, checkedCount: sorted.length, brokenAtSeq: entry.seq };
    }
    const { entryHash, ...rest } = entry;
    const computed = computeAuditEntryHash(rest);
    if (!timingSafeEqualStr(computed, entryHash)) {
      return { valid: false, checkedCount: sorted.length, brokenAtSeq: entry.seq };
    }
    expectedPrev = entryHash;
  }
  return { valid: true, checkedCount: sorted.length, brokenAtSeq: null };
}
