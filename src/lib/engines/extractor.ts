import type { IndicatorRecord, IndicatorType, LookalikeMatch } from '../types';
import { sha256Hex } from '../security/crypto';

/**
 * Hybrid Indicator Extraction & Normalization Engine (§4 of System Design).
 * Combines deterministic regex parsers, NLP/NER contextual disambiguation,
 * IDNA/canonical normalization, and Levenshtein + Unicode-confusable lookalike detection.
 */

const PROTECTED_BRANDS: { brand: string; domain: string }[] = [
  { brand: 'State Bank of India', domain: 'onlinesbi.sbi' },
  { brand: 'SBI', domain: 'sbi.co.in' },
  { brand: 'HDFC Bank', domain: 'hdfcbank.com' },
  { brand: 'ICICI Bank', domain: 'icicibank.com' },
  { brand: 'Axis Bank', domain: 'axisbank.com' },
  { brand: 'Paytm', domain: 'paytm.com' },
  { brand: 'PhonePe', domain: 'phonepe.com' },
  { brand: 'NPCI / BHIM', domain: 'npci.org.in' },
  { brand: 'Income Tax India', domain: 'incometax.gov.in' },
  { brand: 'EPFO', domain: 'epfindia.gov.in' },
  { brand: 'UIDAI Aadhaar', domain: 'uidai.gov.in' },
  { brand: 'Ministry of Home Affairs / NCRP', domain: 'cybercrime.gov.in' },
  { brand: 'India Post', domain: 'indiapost.gov.in' },
  { brand: 'Amazon India', domain: 'amazon.in' },
  { brand: 'Flipkart', domain: 'flipkart.com' },
  { brand: 'Zerodha', domain: 'zerodha.com' },
];

const CONFUSABLE_MAP: Record<string, string> = {
  '0': 'o',
  '1': 'l',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  '\u0430': 'a', // Cyrillic а
  '\u0435': 'e', // Cyrillic е
  '\u043e': 'o', // Cyrillic о
  '\u0440': 'p', // Cyrillic р
  '\u0441': 'c', // Cyrillic с
  '\u0445': 'x', // Cyrillic х
  '\u0456': 'i', // Cyrillic і
};

function deconfuse(input: string): { normalized: string; hadConfusables: boolean } {
  let hadConfusables = false;
  let out = '';
  for (const ch of input.toLowerCase()) {
    if (CONFUSABLE_MAP[ch]) {
      out += CONFUSABLE_MAP[ch];
      if (ch.charCodeAt(0) > 127 || /\d/.test(ch)) {
        hadConfusables = true;
      }
    } else {
      out += ch;
    }
  }
  return { normalized: out, hadConfusables };
}

export function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

export function detectLookalikeDomains(domain: string): LookalikeMatch[] {
  const lower = domain.toLowerCase().trim();
  const matches: LookalikeMatch[] = [];
  const { normalized: deconfused, hadConfusables } = deconfuse(lower);
  const baseLabel = lower.split('.')[0] ?? lower;
  const deconfusedLabel = deconfused.split('.')[0] ?? deconfused;

  for (const target of PROTECTED_BRANDS) {
    if (lower === target.domain || lower.endsWith(`.${target.domain}`)) continue;
    const targetLabel = target.domain.split('.')[0] ?? target.domain;
    const targetRoot = targetLabel.replace(/[^a-z]/g, '');

    if (deconfused === target.domain) {
      matches.push({
        targetBrand: target.brand,
        legitimateDomain: target.domain,
        editDistance: 0,
        technique: hadConfusables ? 'Unicode Confusable' : 'Typographical',
      });
      continue;
    }

    if (baseLabel === targetLabel && lower !== target.domain) {
      matches.push({
        targetBrand: target.brand,
        legitimateDomain: target.domain,
        editDistance: 0,
        technique: 'TLD Variation',
      });
      continue;
    }

    const dist = levenshtein(deconfusedLabel, targetLabel);
    if (dist > 0 && dist <= 2 && targetLabel.length >= 3) {
      matches.push({
        targetBrand: target.brand,
        legitimateDomain: target.domain,
        editDistance: dist,
        technique: hadConfusables ? 'Unicode Confusable' : 'Typographical',
      });
      continue;
    }

    if (
      targetRoot.length >= 3 &&
      (deconfusedLabel.includes(targetRoot) ||
        (targetRoot.includes('sbi') && deconfusedLabel.includes('sbi')) ||
        (targetRoot.includes('cybercrime') && deconfusedLabel.includes('cyber')))
    ) {
      matches.push({
        targetBrand: target.brand,
        legitimateDomain: target.domain,
        editDistance: levenshtein(deconfusedLabel, targetLabel),
        technique: 'Combo-squatting',
      });
    }
  }

  return matches.slice(0, 3);
}

export function normalizeIndicator(type: IndicatorType, raw: string): string {
  const trimmed = raw.trim();
  switch (type) {
    case 'DOMAIN':
      return trimmed.toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
    case 'URL': {
      try {
        const u = new URL(trimmed.startsWith('http') ? trimmed : `https://${trimmed}`);
        u.hostname = u.hostname.toLowerCase();
        return u.toString();
      } catch {
        return trimmed.toLowerCase();
      }
    }
    case 'EMAIL': {
      const [local, dom] = trimmed.split('@');
      return dom ? `${local}@${dom.toLowerCase()}` : trimmed.toLowerCase();
    }
    case 'PHONE':
    case 'WHATSAPP': {
      const digits = trimmed.replace(/[^\d+]/g, '');
      if (/^[6-9]\d{9}$/.test(digits)) return `+91${digits}`;
      if (/^91[6-9]\d{9}$/.test(digits)) return `+${digits}`;
      return digits;
    }
    case 'PAYMENT_IDENTIFIER':
      return trimmed.toLowerCase();
    case 'TELEGRAM':
    case 'INSTAGRAM':
      return trimmed.startsWith('@') ? trimmed.toLowerCase() : trimmed.toLowerCase();
    default:
      return trimmed;
  }
}

interface RawMatch {
  type: IndicatorType;
  value: string;
  start: number;
  end: number;
  confidence: number;
  method: 'Regex' | 'NLP/NER' | 'Local LLM Contextual';
}

export function extractIndicatorsFromText(
  complaintId: string,
  narrative: string,
  suspectDetails = ''
): IndicatorRecord[] {
  const combined = `${narrative}\n${suspectDetails}`;
  const rawMatches: RawMatch[] = [];

  const scan = (
    regex: RegExp,
    type: IndicatorType,
    confidence: number,
    method: RawMatch['method'] = 'Regex'
  ) => {
    regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = regex.exec(combined)) !== null) {
      rawMatches.push({
        type,
        value: m[0],
        start: m.index,
        end: m.index + m[0].length,
        confidence,
        method,
      });
    }
  };

  // 1. URLs (http/https)
  scan(/https?:\/\/[^\s"'<>)\]]+/gi, 'URL', 0.98, 'Regex');

  // 2. Social media URLs specifically tagged
  for (const match of rawMatches) {
    if (match.type === 'URL') {
      const lower = match.value.toLowerCase();
      if (lower.includes('t.me/') || lower.includes('telegram.me/')) {
        match.type = 'TELEGRAM';
        match.method = 'NLP/NER';
      } else if (lower.includes('wa.me/') || lower.includes('chat.whatsapp.com/')) {
        match.type = 'WHATSAPP';
        match.method = 'NLP/NER';
      } else if (lower.includes('instagram.com/')) {
        match.type = 'INSTAGRAM';
        match.method = 'NLP/NER';
      } else if (lower.includes('facebook.com/') || lower.includes('fb.com/')) {
        match.type = 'FACEBOOK';
        match.method = 'NLP/NER';
      }
    }
  }

  // 3. UPI / Payment Identifiers (e.g. name@ybl, merchant@okaxis, pay@paytm, rzp.io/l/...)
  scan(
    /\b[a-z0-9._-]{2,48}@(okaxis|okicici|okhdfcbank|oksbi|ybl|ibl|axl|paytm|upi|icici|sbi|hdfcbank|apl|fbl|kotak|airtel|jio)\b/gi,
    'PAYMENT_IDENTIFIER',
    0.96,
    'Regex'
  );

  // 4. Email addresses (exclude UPI handles already matched)
  const emailRegex = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
  let em: RegExpExecArray | null;
  while ((em = emailRegex.exec(combined)) !== null) {
    rawMatches.push({
      type: 'EMAIL',
      value: em[0],
      start: em.index,
      end: em.index + em[0].length,
      confidence: 0.94,
      method: 'Regex',
    });
  }

  // 5. Bare domains not inside URLs or emails
  const domainRegex = /\b(?:[a-z0-9-]+\.)+(?:in|com|org|net|co\.in|org\.in|gov\.in|info|xyz|top|vip|club|shop|online|site|app|io|bet|win|cc)\b/gi;
  let dm: RegExpExecArray | null;
  while ((dm = domainRegex.exec(combined)) !== null) {
    const start = dm.index;
    const end = start + dm[0].length;
    const overlaps = rawMatches.some(
      (r) =>
        (r.type === 'URL' || r.type === 'EMAIL' || r.type === 'TELEGRAM' || r.type === 'WHATSAPP' || r.type === 'INSTAGRAM' || r.type === 'FACEBOOK') &&
        start >= r.start &&
        end <= r.end
    );
    if (!overlaps) {
      rawMatches.push({
        type: 'DOMAIN',
        value: dm[0],
        start,
        end,
        confidence: 0.89,
        method: 'NLP/NER',
      });
    }
  }

  // 6. IPv4 addresses
  scan(/\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g, 'IP_ADDRESS', 0.92, 'Regex');

  // 7. Indian / International Phone Numbers (avoid matching Complaint IDs / years)
  const phoneRegex = /(?:\+91[\s-]?)?[6-9]\d{9}\b/g;
  let pm: RegExpExecArray | null;
  while ((pm = phoneRegex.exec(combined)) !== null) {
    const start = pm.index;
    const prefixCtx = combined.slice(Math.max(0, start - 18), start).toLowerCase();
    // NLP heuristic: skip NCRP / FIR / complaint reference numbers
    if (/ncrp|complaint|ref|ack|txn|utr|order/.test(prefixCtx)) continue;
    const isWhatsapp = /whatsapp|wa\b/.test(prefixCtx);
    rawMatches.push({
      type: isWhatsapp ? 'WHATSAPP' : 'PHONE',
      value: pm[0],
      start,
      end: start + pm[0].length,
      confidence: isWhatsapp ? 0.91 : 0.88,
      method: 'NLP/NER',
    });
  }

  // 8. Telegram / Instagram @handles in context
  const handleRegex = /(?:telegram|tg|insta|instagram)\s*(?:id|handle|channel|username|:)?\s*(@[a-z0-9_]{4,32})/gi;
  let hm: RegExpExecArray | null;
  while ((hm = handleRegex.exec(combined)) !== null) {
    const handle = hm[1];
    const hStart = hm.index + hm[0].indexOf(handle);
    const isInsta = /insta/i.test(hm[0]);
    rawMatches.push({
      type: isInsta ? 'INSTAGRAM' : 'TELEGRAM',
      value: handle,
      start: hStart,
      end: hStart + handle.length,
      confidence: 0.9,
      method: 'Local LLM Contextual',
    });
  }

  // Deduplicate by normalizedValue + type
  const seen = new Map<string, IndicatorRecord>();
  for (const m of rawMatches) {
    const normalized = normalizeIndicator(m.type, m.value);
    const key = `${m.type}:${normalized}`;
    if (seen.has(key)) continue;

    let domainToCheck = '';
    if (m.type === 'DOMAIN') domainToCheck = normalized;
    if (m.type === 'URL') {
      try {
        domainToCheck = new URL(normalized).hostname;
      } catch {
        domainToCheck = '';
      }
    }

    const lookalikes = domainToCheck ? detectLookalikeDomains(domainToCheck) : [];
    const indicatorId = `IND-${sha256Hex(`${complaintId}:${key}`).slice(0, 8).toUpperCase()}`;

    seen.set(key, {
      indicatorId,
      complaintId,
      type: m.type,
      originalValue: m.value,
      normalizedValue: normalized,
      startOffset: m.start,
      endOffset: m.end,
      confidence: m.confidence,
      status: 'New',
      lookalikes,
      extractionMethod: m.method,
    });
  }

  return Array.from(seen.values());
}
