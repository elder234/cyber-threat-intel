import { config } from '../config.js';
import { UpstreamError } from './http.js';

/**
 * Internal client for the profile-gated Robin headless bridge.
 * Forwards the bridge's sanitized status/message, but never exposes the bridge
 * URL, token, or raw upstream error internals to callers.
 */
export async function callBridge<T>(
  path: string,
  body?: unknown,
  timeoutMs = 30_000,
): Promise<T> {
  if (!config.ROBIN_BRIDGE_URL) {
    throw new UpstreamError('Robin bridge is not configured', 503);
  }
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (config.ROBIN_BRIDGE_TOKEN) {
    headers['x-aegis-bridge-token'] = config.ROBIN_BRIDGE_TOKEN;
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(`${config.ROBIN_BRIDGE_URL}${path}`, {
      method: body === undefined ? 'GET' : 'POST',
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: ctrl.signal,
    });
    if (!res.ok) {
      const detail = await res.json().catch(() => null) as { message?: string; error?: string } | null;
      const msg = typeof detail?.message === 'string'
        ? detail.message.slice(0, 200)
        : `Robin bridge returned HTTP ${res.status}`;
      throw new UpstreamError(msg, res.status >= 400 && res.status < 600 ? res.status : 502);
    }
    return await res.json() as T;
  } catch (err) {
    if (err instanceof UpstreamError) throw err;
    if (err instanceof Error && err.name === 'AbortError') {
      throw new UpstreamError('Robin bridge timed out', 504);
    }
    throw new UpstreamError('Robin bridge unavailable', 503);
  } finally {
    clearTimeout(timer);
  }
}

export interface BridgeResult {
  title: string;
  link: string;
}

export interface BridgeStats {
  engines_queried: number;
  engines_answered: number;
  engines_empty: number;
  engines_failed: number;
  results_kept: number;
  distinct_hosts: number;
}
