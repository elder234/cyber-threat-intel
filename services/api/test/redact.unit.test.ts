import { describe, expect, it } from 'vitest';
import { matchWatchlist, redact, redactUrl, scrubUntrusted } from '../src/lib/redact.js';

const w = (id: string, kind: string, value: string) => ({ id, kind, value, severity: 'high' });

describe('dark-web ingest redaction', () => {
  it('masks emails and long digit runs', () => {
    const out = redact('contact jdoe@acme.com card 4111111111111111 ok');
    expect(out).not.toContain('jdoe@acme.com');
    expect(out).not.toContain('4111111111111111');
    expect(out).toContain('j***@a***');
    expect(out).toContain('41**');
  });

  it('leaves short numbers intact', () => {
    expect(redact('port 8080')).toBe('port 8080');
  });

  it('strips zero-width and bidi formatting characters', () => {
    expect(scrubUntrusted('ab\u200bc\u202ed')).toBe('abcd');
  });

  it('bounds length and collapses whitespace', () => {
    expect(redact('a\n\t  b', 100)).toBe('a b');
    expect(redact('x'.repeat(500), 50)).toHaveLength(50);
  });

  it('redacts emails in URLs but preserves onion addresses', () => {
    const onion = 'http://3bbad7fauom4d6sgppalyqddsqbf5u5p56b5k5uk2zxsy3d6ey2jobad.onion/search?q=x';
    expect(redactUrl(onion)).toBe(onion);
    expect(redactUrl('https://leak.example/dump?contact=jdoe@acme.com')).toContain('j***@a***');
  });
});

describe('watchlist matching', () => {
  it('matches keywords/brand as substrings, case-insensitively', () => {
    const hits = matchWatchlist('BREACH: AcMeCoRp employees', [w('1', 'brand', 'acmecorp')]);
    expect(hits).toHaveLength(1);
    expect(hits[0]?.matched_value).toBe('acmecorp');
  });

  it('requires word boundaries for domain/email/bin', () => {
    expect(matchWatchlist('see notexample.company here', [w('1', 'domain', 'example.com')])).toHaveLength(0);
    expect(matchWatchlist('dump from example.com database', [w('1', 'domain', 'example.com')])).toHaveLength(1);
  });

  it('redacts the snippet before returning it', () => {
    const body = `${'x'.repeat(200)}victim jdoe@acme.com leaked${'y'.repeat(200)}`;
    const hits = matchWatchlist(body, [w('1', 'email', 'jdoe@acme.com')]);
    expect(hits).toHaveLength(1);
    expect(hits[0]?.snippet).not.toContain('jdoe@acme.com');
    expect(hits[0]?.snippet.length).toBeLessThan(300);
  });

  it('ignores empty watch values', () => {
    expect(matchWatchlist('anything', [w('1', 'keyword', '   ')])).toHaveLength(0);
  });
});
