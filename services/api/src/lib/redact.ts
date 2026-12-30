/**
 * Ingest redaction for untrusted dark-web text (mirrors the Rust collector's
 * `aegis-collectors::darkweb::redact` and `match_watchlist`).
 *
 * The platform stores evidence of exposure, not a usable copy of a dump:
 *   * long digit runs (card/BIN/SSN-like) → keep 2-char prefix, star the rest
 *   * emails → `j***@a***`
 *   * whitespace collapsed, length bounded
 *
 * URLs get email masking but not digit-run masking, so legitimate v3 onion
 * addresses (base32, occasionally containing long digit runs) stay usable for
 * operator review.
 */

const MAX_SCAN = 512 * 1024;
const SNIPPET_RADIUS = 80;

export interface WatchTerm {
  id: string;
  kind: string;
  value: string;
  severity: string;
}

export interface TextMatch {
  watchlist_id: string;
  matched_value: string;
  severity: string;
  snippet: string;
}

/** Strip zero-width / bidi / control formatting characters from untrusted text. */
export function scrubUntrusted(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, '');
}

export function collapseWs(text: string): string {
  return text.replace(/[\n\r\t]+/g, ' ').replace(/ {2,}/g, ' ').trim();
}

function maskLongDigits(text: string): string {
  return text.replace(/\d{7,}/g, (m) => m.slice(0, 2) + '*'.repeat(m.length - 2));
}

function maskEmails(text: string): string {
  return text.replace(/[A-Za-z0-9@._+\-]+/g, (token) => {
    const at = token.indexOf('@');
    if (at <= 0) return token;
    const local = token.slice(0, at);
    const domain = token.slice(at + 1);
    if (!local || !domain.includes('.')) return token;
    return `${local[0]}***@${domain[0]}***`;
  });
}

/** Redact and bound a piece of untrusted text before persisting or rendering. */
export function redact(text: string, maxLen = 2000): string {
  const clean = collapseWs(scrubUntrusted(String(text ?? '')));
  return maskEmails(maskLongDigits(clean)).slice(0, maxLen);
}

/** Redact a URL without corrupting base32 onion addresses. */
export function redactUrl(url: string, maxLen = 500): string {
  return maskEmails(collapseWs(scrubUntrusted(String(url ?? '')))).slice(0, maxLen);
}

/** Bounded, redacted context around a match position. */
export function snippetAround(haystack: string, at: number, len: number): string {
  const lo = Math.max(0, at - SNIPPET_RADIUS);
  const hi = Math.min(haystack.length, at + len + SNIPPET_RADIUS);
  return redact(haystack.slice(lo, hi), 300);
}

function boundaryOk(hay: string, pos: number, len: number): boolean {
  const before = pos === 0 ? '' : hay[pos - 1] ?? '';
  const after = pos + len >= hay.length ? '' : hay[pos + len] ?? '';
  const bad = /[a-z0-9.@]/;
  return !bad.test(before) && !bad.test(after);
}

/**
 * Port of Rust `match_watchlist`: exact/boundary for domain|email|bin,
 * substring for keyword|brand. One match per watchlist entry (first occurrence).
 */
export function matchWatchlist(body: string, watch: WatchTerm[]): TextMatch[] {
  if (!body) return [];
  const scan = body.length > MAX_SCAN ? body.slice(0, MAX_SCAN) : body;
  const lower = scan.toLowerCase();
  const matches: TextMatch[] = [];
  for (const w of watch) {
    const needle = w.value.trim().toLowerCase();
    if (!needle) continue;
    const pos = lower.indexOf(needle);
    if (pos < 0) continue;
    if (['domain', 'email', 'bin'].includes(w.kind) && !boundaryOk(lower, pos, needle.length)) {
      continue;
    }
    matches.push({
      watchlist_id: w.id,
      matched_value: w.value,
      severity: w.severity,
      snippet: snippetAround(scan, pos, needle.length),
    });
  }
  return matches;
}
