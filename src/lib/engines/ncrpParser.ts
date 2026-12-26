import JSZip from 'jszip';
import { sha256Hex } from '../security/crypto';
import { sanitizeUntrustedText } from '../security/sanitizer';
import type { ComplaintRecord } from '../types';

export interface ParsedComplaintRow {
  ncrpReference: string;
  reportedDate: string;
  categoryReported: string;
  narrative: string;
  suspectDetails: string;
  amountReportedInr: number;
  sourceRow: number;
}

export interface NcrpParseResult {
  batchId: string;
  rows: ParsedComplaintRow[];
  validationErrors: { row: number; reason: string }[];
  promptInjectionCount: number;
}

function parseCsvLines(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"' && text[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(cell.trim());
      cell = '';
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && text[i + 1] === '\n') i++;
      row.push(cell.trim());
      if (row.some((c) => c.length > 0)) rows.push(row);
      row = [];
      cell = '';
    } else {
      cell += ch;
    }
  }
  row.push(cell.trim());
  if (row.some((c) => c.length > 0)) rows.push(row);
  return rows;
}

function decodeXmlEntities(str: string): string {
  return str
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}

function colRefToIndex(ref: string): number {
  const letters = ref.replace(/\d+/g, '').toUpperCase();
  let idx = 0;
  for (let i = 0; i < letters.length; i++) {
    idx = idx * 26 + (letters.charCodeAt(i) - 64);
  }
  return Math.max(0, idx - 1);
}

/**
 * Safe minimal XLSX parser built on JSZip (prevents prototype pollution / macro execution).
 */
export async function parseXlsxBuffer(buffer: Buffer): Promise<string[][]> {
  const zip = await JSZip.loadAsync(buffer);
  const sharedStringsXml = await zip.file('xl/sharedStrings.xml')?.async('string');
  const sharedStrings: string[] = [];

  if (sharedStringsXml) {
    const siMatches = sharedStringsXml.match(/<si>[\s\S]*?<\/si>/g) ?? [];
    for (const si of siMatches) {
      const tMatches = si.match(/<t[^>]*>([\s\S]*?)<\/t>/g) ?? [];
      const joined = tMatches
        .map((t) => decodeXmlEntities(t.replace(/<[^>]+>/g, '')))
        .join('');
      sharedStrings.push(joined);
    }
  }

  const sheetXml =
    (await zip.file('xl/worksheets/sheet1.xml')?.async('string')) ??
    (await zip.file(/^xl\/worksheets\/sheet\d+\.xml$/)[0]?.async('string'));

  if (!sheetXml) {
    throw new Error('Invalid XLSX archive: no worksheet XML found');
  }

  const rows: string[][] = [];
  const rowMatches = sheetXml.match(/<row\b[^>]*>[\s\S]*?<\/row>/g) ?? [];

  for (const rowXml of rowMatches) {
    const currentRow: string[] = [];
    const cellMatches = rowXml.match(/<c\b([^>]*)>([\s\S]*?)<\/c>/g) ?? [];

    for (const cellXml of cellMatches) {
      const attrMatch = cellXml.match(/<c\b([^>]*)>/);
      const attrs = attrMatch?.[1] ?? '';
      const refMatch = attrs.match(/r="([A-Z]+\d+)"/);
      const typeMatch = attrs.match(/t="([^"]+)"/);
      const colIdx = refMatch ? colRefToIndex(refMatch[1]) : currentRow.length;

      let value = '';
      if (typeMatch?.[1] === 'inlineStr') {
        const isMatch = cellXml.match(/<t[^>]*>([\s\S]*?)<\/t>/);
        value = decodeXmlEntities(isMatch?.[1] ?? '');
      } else {
        const vMatch = cellXml.match(/<v>([\s\S]*?)<\/v>/);
        const rawV = vMatch?.[1] ?? '';
        if (typeMatch?.[1] === 's') {
          value = sharedStrings[Number(rawV)] ?? '';
        } else {
          value = decodeXmlEntities(rawV);
        }
      }

      while (currentRow.length <= colIdx) currentRow.push('');
      currentRow[colIdx] = value.trim();
    }

    if (currentRow.some((c) => c.length > 0)) {
      rows.push(currentRow);
    }
  }

  return rows;
}

export async function parseNcrpFile(params: {
  filename: string;
  buffer: Buffer;
}): Promise<NcrpParseResult> {
  const { filename, buffer } = params;
  const lowerName = filename.toLowerCase();
  let grid: string[][] = [];

  if (lowerName.endsWith('.xlsx')) {
    // Check ZIP magic bytes PK\x03\x04
    if (buffer.length < 4 || buffer[0] !== 0x50 || buffer[1] !== 0x4b) {
      throw new Error('File failed magic-byte validation for XLSX archive');
    }
    grid = await parseXlsxBuffer(buffer);
  } else if (lowerName.endsWith('.csv')) {
    const text = buffer.toString('utf8');
    if (text.includes('\u0000')) {
      throw new Error('Binary null bytes detected in CSV upload');
    }
    grid = parseCsvLines(text);
  } else {
    throw new Error('Unsupported file extension (only .csv and .xlsx allowed)');
  }

  if (grid.length < 2) {
    throw new Error('Uploaded file must include a header row and at least one complaint row');
  }

  const headers = grid[0].map((h) => h.toLowerCase().trim());
  const findCol = (candidates: string[]) =>
    headers.findIndex((h) => candidates.some((c) => h.includes(c)));

  const refIdx = findCol(['acknowledgement', 'ncrp', 'complaint id', 'complaint_id', 'ref']);
  const dateIdx = findCol(['date', 'reported', 'incident']);
  const catIdx = findCol(['category', 'sub category', 'type']);
  const narIdx = findCol(['additional', 'narrative', 'description', 'remarks', 'details']);
  const susIdx = findCol(['suspect', 'website', 'url', 'upi']);
  const amtIdx = findCol(['amount', 'loss', 'inr']);

  if (narIdx === -1 && susIdx === -1) {
    throw new Error(
      'Missing required NCRP column: expected "Crime Additional Information" / "Narrative" or "Suspect Details"'
    );
  }

  const batchId = `BATCH-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${sha256Hex(buffer).slice(0, 6).toUpperCase()}`;
  const rows: ParsedComplaintRow[] = [];
  const validationErrors: { row: number; reason: string }[] = [];
  let promptInjectionCount = 0;

  for (let i = 1; i < grid.length; i++) {
    const cols = grid[i];
    const rowNum = i + 1;
    const rawNar = (narIdx >= 0 ? cols[narIdx] : '') || '';
    const rawSus = (susIdx >= 0 ? cols[susIdx] : '') || '';
    if (!rawNar && !rawSus) {
      validationErrors.push({ row: rowNum, reason: 'Empty Crime Additional Information and Suspect Details' });
      continue;
    }

    const sanNar = sanitizeUntrustedText(rawNar);
    const sanSus = sanitizeUntrustedText(rawSus);
    if (sanNar.promptInjectionDetected || sanSus.promptInjectionDetected) {
      promptInjectionCount++;
    }

    const rawRef = (refIdx >= 0 ? cols[refIdx] : '') || `NCRP-2026-${String(1000 + i)}`;
    const rawDate = (dateIdx >= 0 ? cols[dateIdx] : '') || new Date().toISOString().slice(0, 10);
    const rawCat = (catIdx >= 0 ? cols[catIdx] : '') || 'Financial Cyber Fraud';
    const rawAmt = amtIdx >= 0 ? Number(String(cols[amtIdx]).replace(/[^0-9.]/g, '')) : 0;

    rows.push({
      ncrpReference: sanitizeUntrustedText(rawRef, 80).cleanText,
      reportedDate: sanitizeUntrustedText(rawDate, 32).cleanText,
      categoryReported: sanitizeUntrustedText(rawCat, 120).cleanText,
      narrative: sanNar.cleanText,
      suspectDetails: sanSus.cleanText,
      amountReportedInr: Number.isFinite(rawAmt) ? rawAmt : 0,
      sourceRow: rowNum,
    });
  }

  return { batchId, rows, validationErrors, promptInjectionCount };
}

export function buildComplaintRecord(row: ParsedComplaintRow, batchId: string): ComplaintRecord {
  const sanNar = sanitizeUntrustedText(row.narrative);
  const sanSus = sanitizeUntrustedText(row.suspectDetails);
  const findings = [...sanNar.findings, ...sanSus.findings];
  return {
    complaintId: `CMP-${sha256Hex(`${row.ncrpReference}:${row.sourceRow}`).slice(0, 8).toUpperCase()}`,
    ncrpReference: row.ncrpReference,
    reportedDate: row.reportedDate,
    categoryReported: row.categoryReported,
    narrative: sanNar.cleanText,
    suspectDetails: sanSus.cleanText,
    importBatchId: batchId,
    sourceRow: row.sourceRow,
    amountReportedInr: row.amountReportedInr,
    promptInjectionDetected: findings.length > 0,
    sanitizationNotes: findings,
    createdAt: new Date().toISOString(),
  };
}
