import { z } from 'zod';

export const uuidParam = z.object({ id: z.string().uuid() });

export function parseLimit(value: unknown, def: number, max: number): number {
  const n = Number(value ?? def);
  if (!Number.isFinite(n) || n < 1) return def;
  return Math.min(Math.floor(n), max);
}

export class UpstreamError extends Error {
  statusCode: number;
  constructor(message: string, statusCode = 502) {
    super(message);
    this.name = 'UpstreamError';
    this.statusCode = statusCode;
  }
}

export async function fetchJsonWithTimeout(
  url: string,
  init: RequestInit & { timeoutMs?: number } = {},
): Promise<unknown> {
  const { timeoutMs = 30_000, ...rest } = init;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...rest, signal: ctrl.signal });
    if (!res.ok) {
      const detail = (await res.text().catch(() => '')).slice(0, 300);
      throw new UpstreamError(`upstream HTTP ${res.status}${detail ? `: ${detail}` : ''}`);
    }
    return await res.json();
  } catch (err) {
    if (err instanceof UpstreamError) throw err;
    if (err instanceof Error && err.name === 'AbortError') {
      throw new UpstreamError('upstream timeout');
    }
    throw new UpstreamError(err instanceof Error ? err.message : 'upstream request failed');
  } finally {
    clearTimeout(timer);
  }
}
