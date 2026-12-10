/**
 * KRYPTRION — Copilot Response, Citation Grounding & Audit Privacy Utilities
 *
 * Pure deterministic formatting, grounding, and privacy helpers shared across the Copilot
 * backend (both Render RAG and Gemini operational paths) and UI rendering layers:
 * 1. Removes malformed Markdown artifacts (such as stray `*\`) without altering legitimate
 *    Windows paths (`C:\Windows\System32\vssadmin.exe`) or account strings (`NT AUTHORITY\SYSTEM`).
 * 2. Splits concatenated bracketed citations (`[ALERT-X, KNOW-Y]`, `[ALERT-X][KNOW-Y]`,
 *    or `[guide.pdf (p. 2), handbook.pdf (p. 5)]`) into separate, individually renderable tokens.
 * 3. Strips fabricated bracketed citations (both `ALERT/TASK/AUDIT/KNOW-*` and `*.pdf` refs)
 *    that were NOT present in the server-retrieved records.
 * 4. Deduplicates and partitions citations into Live Operational Evidence vs Knowledge Base (RAG) Evidence.
 * 5. Masks full user email addresses in audit summaries to avoid unnecessary PII exposure.
 */

const BRACKETED_CITATION_GROUP_REGEX =
  /\[((?:(?:KNOW|ALERT|TASK|AUDIT)-[A-Za-z0-9._-]+)(?:\s*[,;/]\s*(?:KNOW|ALERT|TASK|AUDIT)-[A-Za-z0-9._-]+)+)\]/g;

const BRACKETED_PDF_CITATION_GROUP_REGEX =
  /\[((?:[^\[\],;]+\.pdf(?:\s*\(p\.\s*[A-Za-z0-9-]+\))?)(?:\s*[,;]\s*[^\[\],;]+\.pdf(?:\s*\(p\.\s*[A-Za-z0-9-]+\))?)+)\]/gi;

const ADJACENT_CITATIONS_REGEX =
  /(\[(?:(?:KNOW|ALERT|TASK|AUDIT)-[A-Za-z0-9._-]+|[^\[\]]+\.pdf(?:\s*\(p\.\s*[A-Za-z0-9-]+\))?)\])(?=\[(?:(?:KNOW|ALERT|TASK|AUDIT)-[A-Za-z0-9._-]+|[^\[\]]+\.pdf(?:\s*\(p\.\s*[A-Za-z0-9-]+\))?)\])/gi;

const SINGLE_BRACKETED_CITATION_REGEX =
  /\[((?:KNOW|ALERT|TASK|AUDIT)-[A-Za-z0-9._-]+)\]/g;

const SINGLE_BRACKETED_PDF_CITATION_REGEX =
  /\[([^\[\]]+\.pdf(?:\s*\(p\.\s*[A-Za-z0-9-]+\))?)\]/gi;

const FULL_EMAIL_ADDRESS_REGEX =
  /\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

/**
 * Masks full user email addresses (e.g. `alice.smith@company.com` -> `a***@[redacted]`)
 * to prevent unnecessary PII exposure in audit summaries while keeping records readable.
 */
export function maskEmailAddresses(text: string): string {
  if (!text) return '';
  return text.replace(FULL_EMAIL_ADDRESS_REGEX, '$1***@[redacted]');
}

/**
 * Cleans malformed Markdown escape artifacts (notably stray `*\` emitted by LLMs)
 * and normalizes concatenated citation brackets into distinct tokens.
 */
export function cleanCopilotMarkdown(rawText: string): string {
  if (!rawText) return '';

  let cleaned = rawText.replace(/\r\n/g, '\n');

  // 1. Repair broken bold/italic closures like `**text*\` -> `**text**` or `*text*\` -> `*text*`
  cleaned = cleaned
    .replace(/\*\*([^*\n]+?)\*\\/g, '**$1**')
    .replace(/(^|[^*])\*([^*\n]+?)\*\\/g, '$1*$2*');

  // 2. Remove any remaining stray `*\` artifacts (never valid in Windows paths because `*` is illegal in paths)
  cleaned = cleaned.replace(/\*\\/g, '');

  // 3. Remove stray standalone escaped asterisk artifacts at end of lines or after punctuation (e.g. `.\*` or ` \* `)
  cleaned = cleaned
    .replace(/\\\*(?=\s|$|[.,;:!?)])/g, '')
    .replace(/(^|\s)\\\*(?=\s|$)/gm, '$1');

  // 4. Separate comma/semicolon-concatenated operational/knowledge citations inside a single bracket:
  //    e.g. `[ALERT-ALT-1, KNOW-T1486-1]` -> `[ALERT-ALT-1] [KNOW-T1486-1]`
  cleaned = cleaned.replace(BRACKETED_CITATION_GROUP_REGEX, (_match, group: string) =>
    group
      .split(/\s*[,;/]\s*/)
      .map((id) => id.trim())
      .filter(Boolean)
      .map((id) => `[${id}]`)
      .join(' ')
  );

  // 4b. Separate comma/semicolon-concatenated PDF citations inside a single bracket:
  //     e.g. `[nist.pdf (p. 2), cisa.pdf (p. 5)]` -> `[nist.pdf (p. 2)] [cisa.pdf (p. 5)]`
  cleaned = cleaned.replace(BRACKETED_PDF_CITATION_GROUP_REGEX, (_match, group: string) =>
    group
      .split(/\s*[,;]\s*/)
      .map((id) => id.trim())
      .filter(Boolean)
      .map((id) => `[${id}]`)
      .join(' ')
  );

  // 5. Ensure adjacent bracketed citations are separated by a space:
  //    e.g. `[ALERT-ALT-1][KNOW-T1486-1]` -> `[ALERT-ALT-1] [KNOW-T1486-1]`
  cleaned = cleaned.replace(ADJACENT_CITATIONS_REGEX, '$1 ');

  // 6. Collapse excessive blank lines while preserving clean paragraph spacing
  cleaned = cleaned.replace(/\n{3,}/g, '\n\n');

  return cleaned.trim();
}

/**
 * Strips any bracketed `[ALERT-*]`, `[TASK-*]`, `[AUDIT-*]`, `[KNOW-*]`, or `[*.pdf ...]` citations
 * from model or RAG output that were NOT actually retrieved by the server.
 * Prevents hallucinated/ungrounded citations from reaching the UI across all four roles.
 */
export function enforceRetrievedCitationGrounding(
  text: string,
  allowedCitationIds: string[]
): string {
  if (!text) return '';

  const normalizedAllowed = new Map<string, string>();
  const normalizedAllowedSources = new Set<string>();
  for (const id of allowedCitationIds || []) {
    const trimmed = typeof id === 'string' ? id.trim() : '';
    if (trimmed) {
      const upper = trimmed.toUpperCase();
      normalizedAllowed.set(upper, trimmed);
      // Also allow exact filename match when PDF citation includes page number (e.g. "nist.pdf (p. 4)")
      const pdfFileOnly = upper.replace(/\s*\(P\.\s*[A-Z0-9-]+\)$/i, '').trim();
      if (pdfFileOnly.endsWith('.PDF')) {
        normalizedAllowedSources.add(pdfFileOnly);
      }
    }
  }

  let grounded = text.replace(SINGLE_BRACKETED_CITATION_REGEX, (_match, rawId: string) => {
    const canonical = normalizedAllowed.get(rawId.trim().toUpperCase());
    if (canonical) {
      return `[${canonical}]`;
    }
    return '';
  });

  grounded = grounded.replace(SINGLE_BRACKETED_PDF_CITATION_REGEX, (_match, rawPdf: string) => {
    const normalized = rawPdf.trim().replace(/\s+/g, ' ').toUpperCase();
    const canonical = normalizedAllowed.get(normalized);
    if (canonical) {
      return `[${canonical}]`;
    }
    // Permit bare `[file.pdf]` only if that exact PDF filename was retrieved (without fabricating page numbers)
    if (normalized.endsWith('.PDF') && normalizedAllowedSources.has(normalized)) {
      return `[${rawPdf.trim()}]`;
    }
    return '';
  });

  // Clean up any double spaces or empty parentheses left after stripping an unretrieved citation
  return grounded
    .replace(/\(\s*\)/g, '')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/[ \t]+([.,;:])/g, '$1')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

/**
 * Full deterministic post-processing pipeline for Copilot advisory and RAG responses.
 */
export function formatAndGroundCopilotResponse(
  rawText: string,
  allowedCitationIds: string[]
): string {
  const cleaned = cleanCopilotMarkdown(rawText);
  return enforceRetrievedCitationGrounding(cleaned, allowedCitationIds);
}

/**
 * Deduplicates citations cleanly while preserving original order and individual source IDs.
 */
export function deduplicateCitations(citations: string[]): string[] {
  const seen = new Set<string>();
  const unique: string[] = [];

  for (const item of citations || []) {
    const trimmed = typeof item === 'string' ? item.trim() : '';
    if (!trimmed) continue;
    const key = trimmed.toUpperCase();
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(trimmed);
    }
  }

  return unique;
}

/**
 * Partitions retrieved citations into Live Operational Evidence (`ALERT-*`, `TASK-*`, `AUDIT-*`)
 * versus Knowledge Base / RAG Evidence (`KNOW-*`, PDF sources with page numbers, etc.).
 */
export function partitionCitationsBySource(citations: string[]): {
  liveOperational: string[];
  ragKnowledge: string[];
} {
  const unique = deduplicateCitations(citations);
  const liveOperational: string[] = [];
  const ragKnowledge: string[] = [];

  for (const cit of unique) {
    if (/^(?:ALERT|TASK|AUDIT)-/i.test(cit)) {
      liveOperational.push(cit);
    } else {
      ragKnowledge.push(cit);
    }
  }

  return { liveOperational, ragKnowledge };
}
