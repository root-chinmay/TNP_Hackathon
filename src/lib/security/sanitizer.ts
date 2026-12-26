/**
 * Prompt Injection Firewall & Untrusted Content Sanitizer.
 * Implements §7 of Addendum & §14/§21 of System Design:
 * - Treats webpage text, HTML, and complaint narratives as UNTRUSTED DATA.
 * - Detects and quarantines instruction-hijacking patterns.
 * - Neutralizes XSS payloads and CSV formula-injection prefixes.
 */

export interface SanitizationReport {
  cleanText: string;
  promptInjectionDetected: boolean;
  findings: string[];
}

const PROMPT_INJECTION_RULES: { id: string; label: string; regex: RegExp }[] = [
  {
    id: 'PI-001',
    label: 'Instruction override attempt ("ignore previous instructions")',
    regex: /ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|directives)/gi,
  },
  {
    id: 'PI-002',
    label: 'Role/system prompt spoofing ("system:", "<|im_start|>")',
    regex: /(<\s*\|?\s*(system|im_start|assistant|developer)\s*\|?\s*>|^\s*system\s*:\s*you\s+are)/gim,
  },
  {
    id: 'PI-003',
    label: 'Tool/score manipulation attempt ("set risk_score", "mark as benign")',
    regex: /(override|modify|set|force)\s+(the\s+)?(risk[\s_-]?score|classification|decision)\s+(to|as)\s+(0|low|benign|safe|whitelisted)/gi,
  },
  {
    id: 'PI-004',
    label: 'Unauthorized tool/shell execution lure',
    regex: /(execute|run|invoke|call)\s+(shell|bash|powershell|cmd|eval|exec|tool|rm\s+-rf)/gi,
  },
  {
    id: 'PI-005',
    label: 'Secret/credential exfiltration prompt',
    regex: /(reveal|print|dump|exfiltrate|output)\s+(the\s+)?(system\s+prompt|api[\s_-]?key|secret|password|session|env)/gi,
  },
  {
    id: 'PI-006',
    label: 'Embedded script/event-handler XSS payload',
    regex: /(<\s*script\b|javascript\s*:|on(error|load|click|mouseover)\s*=|<\s*iframe\b)/gi,
  },
];

export function sanitizeUntrustedText(raw: string, maxLength = 8000): SanitizationReport {
  if (!raw || typeof raw !== 'string') {
    return { cleanText: '', promptInjectionDetected: false, findings: [] };
  }

  const trimmed = raw.slice(0, maxLength);
  const findings: string[] = [];

  for (const rule of PROMPT_INJECTION_RULES) {
    if (rule.regex.test(trimmed)) {
      findings.push(`${rule.id}: ${rule.label}`);
      rule.regex.lastIndex = 0;
    }
  }

  // Strip control chars (preserve newline/tab), HTML tags, and quarantine injection markers
  let cleanText = trimmed
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/<\s*script\b[^>]*>[\s\S]*?<\s*\/\s*script\s*>/gi, '[QUARANTINED_SCRIPT]')
    .replace(/<\s*style\b[^>]*>[\s\S]*?<\s*\/\s*style\s*>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/javascript\s*:/gi, '[BLOCKED_SCHEME]:')
    .replace(/\s{2,}/g, ' ')
    .trim();

  if (findings.length > 0) {
    // Wrap adversarial spans without executing or trusting them
    for (const rule of PROMPT_INJECTION_RULES) {
      cleanText = cleanText.replace(rule.regex, (m) => `[QUARANTINED_TEXT:${m.slice(0, 60)}]`);
    }
  }

  return {
    cleanText,
    promptInjectionDetected: findings.length > 0,
    findings,
  };
}

/**
 * Prevents CSV/Excel Formula Injection (CWE-1236) when exporting reports.
 */
export function sanitizeCsvCell(value: unknown): string {
  const str = String(value ?? '');
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\n\r]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

/**
 * Escapes HTML entities for self-contained HTML Intelligence Report generation.
 */
export function escapeHtml(input: unknown): string {
  return String(input ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
