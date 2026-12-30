import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { config } from '../config.js';
import { pool } from '../db/pool.js';
import { audit } from '../lib/audit.js';
import { uuidParam } from '../lib/http.js';
import { matchWatchlist, redact, redactUrl, type TextMatch } from '../lib/redact.js';
import { callBridge, type BridgeResult, type BridgeStats } from '../lib/robin.js';

/**
 * Feature F-DARKWEB + Robin headless sidecar — dark-web monitor API.
 *
 * The Tor-routed collector (`aegis-collectors::darkweb`) writes rows into
 * `aegis.darkweb_hits`; this route surfaces them, manages the watchlist and
 * sources, and raises an alert (via `aegis.raise_alert`) for any hit that hasn't
 * been alerted yet — so dark-web exposure reaches the live feed and notification
 * channels through the same engine as every other alert (Module 11).
 *
 * When the opt-in `--profile robin` sidecar is running, `/health`, `/search`
 * and `/investigate` proxy to its internal HTTP bridge. Robin provides Tor
 * bootstrapping, 16 live onion search engines, and (with a model key) LLM query
 * refinement, relevance filtering, grounded summaries and pivots. Every
 * untrusted string is redacted and bounded on ingest here before persistence.
 *
 * Permissions:
 *   - watchlist:write  → mutate the watchlist (admin, analyst)
 *   - darkweb:run      → run discovery/investigations, manage sources (admin, analyst)
 *   - darkweb:read     → read sources, hits, investigations (admin, analyst, viewer)
 */

const WATCH_KINDS = ['domain', 'email', 'keyword', 'brand', 'bin'] as const;
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
const HIT_STATUS = ['new', 'reviewed', 'false_positive', 'actioned'] as const;
const SOURCE_FORMATS = ['html', 'json'] as const;

const createWatch = z.object({
  kind: z.enum(WATCH_KINDS),
  value: z.string().min(1).max(255),
  label: z.string().max(120).optional(),
  severity: z.enum(SEVERITIES).default('high'),
  enabled: z.boolean().default(true),
});
const updateWatch = createWatch.partial();

const searchBody = z.object({ query: z.string().trim().min(1).max(200) });
// Keys match Robin's upstream prompts.PRESETS exactly.
const INVESTIGATE_PRESETS = [
  'threat_intel', 'corporate_espionage', 'personal_identity', 'ransomware_malware',
] as const;
const investigateBody = z.object({
  query: z.string().trim().min(1).max(200),
  preset: z.enum(INVESTIGATE_PRESETS).default('threat_intel'),
  max_results: z.coerce.number().int().min(10).max(100).optional(),
  max_scrape: z.coerce.number().int().min(3).max(20).optional(),
});

const createSource = z.object({
  name: z.string().trim().min(1).max(120),
  kind: z.enum(['leak_site', 'paste', 'forum']).default('leak_site'),
  url: z.string().trim().min(1).max(500),
  is_onion: z.boolean().optional(),
  format: z.enum(SOURCE_FORMATS).default('html'),
  enabled: z.boolean().default(false),
  poll_interval_secs: z.coerce.number().int().min(300).max(86400).default(3600),
});
const updateSource = createSource.partial();

export default async function darkwebRoutes(app: FastifyInstance): Promise<void> {
  // ── Watchlist CRUD ─────────────────────────────────────────────────────────
  app.get('/watchlist', { preHandler: [app.requirePerms('darkweb:read')], schema: { tags: ['darkweb'] } },
    async () => {
      const { rows } = await pool.query(
        `SELECT id, kind, value, label, severity, enabled, created_at, updated_at
           FROM aegis.watchlist ORDER BY created_at DESC`);
      return { data: rows };
    });

  app.post('/watchlist', { preHandler: [app.requirePerms('watchlist:write')], schema: { tags: ['darkweb'] } },
    async (req, reply) => {
      const parsed = createWatch.safeParse(req.body);
      if (!parsed.success) return reply.code(400).send({ error: 'bad_request', details: parsed.error.flatten() });
      const b = parsed.data;
      try {
        const { rows } = await pool.query(
          `INSERT INTO aegis.watchlist (kind, value, label, severity, enabled, created_by)
           VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
          [b.kind, b.value, b.label ?? null, b.severity, b.enabled, req.user.sub]);
        await audit(req, { action: 'watchlist.create', resource: 'watchlist', resourceId: rows[0].id });
        return reply.code(201).send(rows[0]);
      } catch (e) {
        if ((e as { code?: string }).code === '23505') {
          return reply.code(409).send({ error: 'duplicate', message: 'That kind+value is already watched.' });
        }
        throw e;
      }
    });

  app.patch('/watchlist/:id', { preHandler: [app.requirePerms('watchlist:write')], schema: { tags: ['darkweb'] } },
    async (req, reply) => {
      const p = uuidParam.safeParse(req.params); if (!p.success) return reply.code(400).send({ error: 'bad_request' });
      const { id } = p.data;
      const parsed = updateWatch.safeParse(req.body);
      if (!parsed.success) return reply.code(400).send({ error: 'bad_request', details: parsed.error.flatten() });
      const b = parsed.data;
      const sets: string[] = [];
      const sqlParams: unknown[] = [];
      const set = (col: string, val: unknown) => { sqlParams.push(val); sets.push(`${col} = $${sqlParams.length}`); };
      if (b.kind !== undefined) set('kind', b.kind);
      if (b.value !== undefined) set('value', b.value);
      if (b.label !== undefined) set('label', b.label);
      if (b.severity !== undefined) set('severity', b.severity);
      if (b.enabled !== undefined) set('enabled', b.enabled);
      if (!sets.length) return reply.code(400).send({ error: 'no_fields' });
      sqlParams.push(id);
      const { rows } = await pool.query(
        `UPDATE aegis.watchlist SET ${sets.join(', ')} WHERE id = $${sqlParams.length} RETURNING *`, sqlParams);
      if (!rows.length) return reply.code(404).send({ error: 'not_found' });
      await audit(req, { action: 'watchlist.update', resource: 'watchlist', resourceId: id });
      return rows[0];
    });

  app.delete('/watchlist/:id', { preHandler: [app.requirePerms('watchlist:write')], schema: { tags: ['darkweb'] } },
    async (req, reply) => {
      const p = uuidParam.safeParse(req.params); if (!p.success) return reply.code(400).send({ error: 'bad_request' });
      const { id } = p.data;
      const { rowCount } = await pool.query('DELETE FROM aegis.watchlist WHERE id = $1', [id]);
      if (!rowCount) return reply.code(404).send({ error: 'not_found' });
      await audit(req, { action: 'watchlist.delete', resource: 'watchlist', resourceId: id });
      return reply.code(204).send();
    });

  // ── Robin bridge health ─────────────────────────────────────────────────────
  app.get('/health', {
    preHandler: [app.requirePerms('darkweb:read')],
    config: { rateLimit: { max: 30, timeWindow: '1 minute' } },
    schema: { tags: ['darkweb'] },
  }, async (req) => {
    const deep = (req.query as { deep?: string })?.deep === '1';
    if (!config.ROBIN_BRIDGE_URL) {
      return {
        bridge: 'down', tor: 'unknown', llm: 'none', llmModel: null,
        enginesUp: 0, enginesTotal: 0, message: 'Robin sidecar not enabled (docker compose --profile robin up -d)',
      };
    }
    try {
      const raw = await callBridge<{
        bridge?: string;
        tor?: { status?: string };
        llm?: { status?: string; model?: string | null };
        engines?: { up?: number; total?: number; items?: unknown[] } | null;
      }>(deep ? '/health?engines=1' : '/health', undefined, deep ? 120_000 : 8_000);
      return {
        bridge: raw.bridge ?? 'up',
        tor: raw.tor?.status ?? 'unknown',
        llm: raw.llm?.status ?? 'none',
        llmModel: raw.llm?.model ?? null,
        enginesUp: raw.engines?.up ?? 0,
        enginesTotal: raw.engines?.total ?? 0,
        engines: deep ? raw.engines?.items ?? [] : undefined,
      };
    } catch {
      return {
        bridge: 'down', tor: 'unknown', llm: 'none', llmModel: null,
        enginesUp: 0, enginesTotal: 0, message: 'Robin bridge unreachable — is --profile robin running?',
      };
    }
  });

  // ── Robin discovery: search-only (no LLM key needed) ────────────────────────
  app.post('/search', {
    preHandler: [app.requirePerms('darkweb:run')],
    config: { rateLimit: { max: 8, timeWindow: '1 minute' } },
    schema: { tags: ['darkweb'] },
  }, async (req, reply) => {
    const parsed = searchBody.safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: 'bad_request', details: parsed.error.flatten() });
    const { query } = parsed.data;
    let raw: { status?: string; results?: BridgeResult[]; stats?: BridgeStats };
    try {
      raw = await callBridge('/search', { query }, 240_000);
    } catch (e) {
      return reply.code((e as { statusCode?: number }).statusCode ?? 503).send({
        error: 'bridge_unavailable', message: (e as Error).message,
      });
    }
    const results = (Array.isArray(raw.results) ? raw.results : []).slice(0, 100).map((r) => ({
      title: redact(r.title, 300),
      link: redactUrl(r.link, 500),
    }));
    const stats = raw.stats ?? {
      engines_queried: 0, engines_answered: 0, engines_empty: 0,
      engines_failed: 0, results_kept: results.length, distinct_hosts: 0,
    };
    const sourceId = await ensureDiscoverySource(query, results[0]?.link ?? '');
    const hitsCreated = await persistDerivedHits(sourceId, results, '', `robin://search/${sourceId}`);
    await audit(req, { action: 'darkweb.search', resource: 'darkweb', metadata: { query: redact(query, 100), results: results.length } });
    return {
      status: raw.status ?? 'ok',
      query: redact(query, 200),
      results,
      stats,
      sourceId,
      hitsCreated,
      enginesUnreachable: raw.status === 'engines_unreachable' || stats.engines_answered === 0,
    };
  });

  // ── Robin AI investigation (requires a model key on the sidecar) ────────────
  app.post('/investigate', {
    preHandler: [app.requirePerms('darkweb:run')],
    config: { rateLimit: { max: 4, timeWindow: '1 minute' } },
    schema: { tags: ['darkweb'] },
  }, async (req, reply) => {
    const parsed = investigateBody.safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: 'bad_request', details: parsed.error.flatten() });
    const b = parsed.data;
    let raw: {
      status?: string; query?: string; refined_query?: string; model?: string;
      preset?: string; summary?: string;
      sources?: BridgeResult[]; pivots?: string[]; search_stats?: BridgeStats;
    };
    try {
      raw = await callBridge('/investigate', b, 420_000);
    } catch (e) {
      return reply.code((e as { statusCode?: number }).statusCode ?? 503).send({
        error: 'bridge_unavailable', message: (e as Error).message,
      });
    }
    const summary = redact(raw.summary ?? '', 12_000);
    const sources = (Array.isArray(raw.sources) ? raw.sources : []).slice(0, 100).map((s) => ({
      title: redact(s.title, 300),
      link: redactUrl(s.link, 500),
    }));
    const pivots = (Array.isArray(raw.pivots) ? raw.pivots : []).slice(0, 10).map((p) => redact(p, 200));
    const { rows } = await pool.query(
      `INSERT INTO aegis.darkweb_investigations
         (query, refined_query, preset, status, model, summary, sources, pivots, search_stats, requested_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9::jsonb,$10)
       RETURNING id, query, refined_query, preset, status, model, summary, sources, pivots, search_stats, requested_by, created_at`,
      [
        redact(raw.query ?? b.query, 200),
        redact(raw.refined_query ?? '', 200),
        redact(raw.preset ?? b.preset, 40),
        redact(raw.status ?? 'ok', 40),
        redact(raw.model ?? '', 120),
        summary,
        JSON.stringify(sources),
        pivots,
        JSON.stringify(raw.search_stats ?? {}),
        req.user.sub,
      ]);
    const sourceId = await ensureDiscoverySource(b.query, sources[0]?.link ?? '');
    const hitsCreated = await persistDerivedHits(sourceId, sources, summary, `robin://investigation/${rows[0].id}`);
    await audit(req, {
      action: 'darkweb.investigate', resource: 'darkweb_investigation', resourceId: rows[0].id,
      metadata: { status: rows[0].status, hitsCreated },
    });
    return { ...rows[0], sourceId, hitsCreated };
  });

  app.get('/investigations', {
    preHandler: [app.requirePerms('darkweb:read')], schema: { tags: ['darkweb'] },
  }, async (req) => {
    const q = z.object({ limit: z.coerce.number().int().min(1).max(100).default(20) }).safeParse(req.query);
    if (!q.success) return { data: [] };
    const { rows } = await pool.query(
      `SELECT id, query, refined_query, preset, status, model, summary, sources, pivots, search_stats, requested_by, created_at
         FROM aegis.darkweb_investigations ORDER BY created_at DESC LIMIT $1`, [q.data.limit]);
    return { data: rows };
  });

  app.get('/investigations/:id', {
    preHandler: [app.requirePerms('darkweb:read')], schema: { tags: ['darkweb'] },
  }, async (req, reply) => {
    const p = uuidParam.safeParse(req.params); if (!p.success) return reply.code(400).send({ error: 'bad_request' });
    const { rows } = await pool.query(
      `SELECT id, query, refined_query, preset, status, model, summary, sources, pivots, search_stats, requested_by, created_at, updated_at
         FROM aegis.darkweb_investigations WHERE id = $1`, [p.data.id]);
    if (!rows.length) return reply.code(404).send({ error: 'not_found' });
    return rows[0];
  });

  // ── Sources ─────────────────────────────────────────────────────────────────
  app.get('/sources', { preHandler: [app.requirePerms('darkweb:read')], schema: { tags: ['darkweb'] } },
    async () => {
      const { rows } = await pool.query(
        `SELECT id, name, kind, url, format, is_onion, enabled, poll_interval_secs,
                last_polled_at, health, discovered_via, discovered_at
           FROM aegis.darkweb_sources ORDER BY created_at DESC, name`);
      return { data: rows };
    });

  app.post('/sources', { preHandler: [app.requirePerms('darkweb:run')], schema: { tags: ['darkweb'] } },
    async (req, reply) => {
      const parsed = createSource.safeParse(req.body);
      if (!parsed.success) return reply.code(400).send({ error: 'bad_request', details: parsed.error.flatten() });
      const b = parsed.data;
      let valid: { url: string; isOnion: boolean };
      try { valid = validateSourceUrl(b.url, b.is_onion, b.enabled); }
      catch (e) { return reply.code(400).send({ error: 'bad_request', message: (e as Error).message }); }
      try {
        const { rows } = await pool.query(
          `INSERT INTO aegis.darkweb_sources
             (name, kind, url, is_onion, format, enabled, poll_interval_secs, discovered_via, discovered_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,'manual',now())
           RETURNING id, name, kind, url, format, is_onion, enabled, poll_interval_secs,
                     last_polled_at, health, discovered_via, discovered_at`,
          [b.name, b.kind, valid.url, valid.isOnion, b.format, b.enabled, b.poll_interval_secs]);
        await audit(req, { action: 'darkweb_source.create', resource: 'darkweb_source', resourceId: rows[0].id });
        return reply.code(201).send(rows[0]);
      } catch (e) {
        if ((e as { code?: string }).code === '23505') {
          return reply.code(409).send({ error: 'duplicate', message: 'That source name is already in use.' });
        }
        throw e;
      }
    });

  app.patch('/sources/:id', { preHandler: [app.requirePerms('darkweb:run')], schema: { tags: ['darkweb'] } },
    async (req, reply) => {
      const p = uuidParam.safeParse(req.params); if (!p.success) return reply.code(400).send({ error: 'bad_request' });
      const { id } = p.data;
      const parsed = updateSource.safeParse(req.body);
      if (!parsed.success) return reply.code(400).send({ error: 'bad_request', details: parsed.error.flatten() });
      const b = parsed.data;
      const sets: string[] = [];
      const params: unknown[] = [];
      const set = (col: string, val: unknown) => { params.push(val); sets.push(`${col} = $${params.length}`); };
      if (b.name !== undefined) set('name', b.name);
      if (b.kind !== undefined) set('kind', b.kind);
      if (b.format !== undefined) set('format', b.format);
      if (b.poll_interval_secs !== undefined) set('poll_interval_secs', b.poll_interval_secs);
      if (b.url !== undefined) {
        let valid: { url: string; isOnion: boolean };
        try { valid = validateSourceUrl(b.url, b.is_onion, b.enabled); }
        catch (e) { return reply.code(400).send({ error: 'bad_request', message: (e as Error).message }); }
        set('url', valid.url);
        set('is_onion', valid.isOnion);
      } else if (b.is_onion !== undefined) {
        return reply.code(400).send({ error: 'bad_request', message: 'is_onion is derived from url; update url instead.' });
      }
      if (b.enabled !== undefined) {
        // Re-check the stored row so a placeholder or discovery snapshot can
        // never be enabled directly.
        const { rows: existing } = await pool.query(
          'SELECT url, is_onion, kind FROM aegis.darkweb_sources WHERE id = $1', [id]);
        if (!existing.length) return reply.code(404).send({ error: 'not_found' });
        if (b.enabled) {
          if (existing[0].kind === 'discovery') {
            return reply.code(400).send({
              error: 'bad_request',
              message: 'Promote this discovery candidate into a manual source before enabling it.',
            });
          }
          try { validateSourceUrl(existing[0].url, existing[0].is_onion, true); }
          catch (e) { return reply.code(400).send({ error: 'bad_request', message: (e as Error).message }); }
        }
        set('enabled', b.enabled);
      }
      if (!sets.length) return reply.code(400).send({ error: 'no_fields' });
      params.push(id);
      const { rows } = await pool.query(
        `UPDATE aegis.darkweb_sources SET ${sets.join(', ')}
          WHERE id = $${params.length}
          RETURNING id, name, kind, url, format, is_onion, enabled, poll_interval_secs,
                    last_polled_at, health, discovered_via, discovered_at`, params);
      if (!rows.length) return reply.code(404).send({ error: 'not_found' });
      await audit(req, { action: 'darkweb_source.update', resource: 'darkweb_source', resourceId: id });
      return rows[0];
    });

  // ── Hits ─────────────────────────────────────────────────────────────────────
  /** GET /api/darkweb/hits — list recent hits, raising alerts for un-alerted ones. */
  app.get('/hits', { preHandler: [app.requirePerms('darkweb:read')], schema: { tags: ['darkweb'] } },
    async (req, reply) => {
      const q = z.object({ limit: z.coerce.number().int().min(1).max(500).default(100) }).safeParse(req.query);
      if (!q.success) return reply.code(400).send({ error: 'bad_request' });
      const limit = q.data.limit;
      await raiseAlertsForNewHits();
      const { rows } = await pool.query(
        `SELECT h.id, h.source_id, s.name AS source_name, h.watchlist_id, h.url,
                h.matched_value, h.snippet, h.severity, h.observed_at, h.alert_id, h.status
           FROM aegis.darkweb_hits h
           JOIN aegis.darkweb_sources s ON s.id = h.source_id
          ORDER BY h.observed_at DESC
          LIMIT $1`, [limit]);
      return { data: rows };
    });

  /** PATCH /api/darkweb/hits/:id — triage a hit (status). */
  app.patch('/hits/:id', { preHandler: [app.requirePerms('darkweb:read')], schema: { tags: ['darkweb'] } },
    async (req, reply) => {
      const p = uuidParam.safeParse(req.params); if (!p.success) return reply.code(400).send({ error: 'bad_request' });
      const { id } = p.data;
      const status = (req.body as { status?: string })?.status;
      if (!status || !HIT_STATUS.includes(status as typeof HIT_STATUS[number])) {
        return reply.code(400).send({ error: 'bad_request', message: `status must be one of ${HIT_STATUS.join(', ')}` });
      }
      const { rows } = await pool.query(
        'UPDATE aegis.darkweb_hits SET status = $2 WHERE id = $1 RETURNING id, status', [id, status]);
      if (!rows.length) return reply.code(404).send({ error: 'not_found' });
      await audit(req, { action: 'darkweb_hit.triage', resource: 'darkweb_hit', resourceId: id, metadata: { status } });
      return rows[0];
    });
}

/** Validate a source URL and enforce that `.onion` always implies Tor routing. */
function validateSourceUrl(raw: string, declaredIsOnion?: boolean, enabling = false): { url: string; isOnion: boolean } {
  let parsed: URL;
  try { parsed = new URL(raw); }
  catch { throw new Error('url must be a valid http(s) URL'); }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('url must use http or https');
  }
  const host = parsed.hostname.toLowerCase();
  if (!host || host.includes('REPLACE-WITH-CURRENT')) {
    throw new Error('replace placeholder onion addresses with a current address before enabling');
  }
  const isOnion = host.endsWith('.onion');
  if (declaredIsOnion !== undefined && declaredIsOnion !== isOnion) {
    throw new Error('is_onion must match the URL host (.onion addresses require Tor)');
  }
  if (enabling && isOnion && !process.env.TOR_SOCKS_PROXY) {
    throw new Error('TOR_SOCKS_PROXY is not configured — onion sources fail closed');
  }
  return { url: redactUrl(parsed.toString(), 500), isOnion };
}

/** Synthetic, disabled source row tying Robin-discovered results to `darkweb_hits`. */
async function ensureDiscoverySource(label: string, primaryLink: string): Promise<string> {
  const name = `Robin: ${redact(label, 100)}`;
  let url = 'http://robin-discovery.invalid/';
  let isOnion = false;
  try {
    const parsed = new URL(primaryLink);
    if (['http:', 'https:'].includes(parsed.protocol)) {
      url = redactUrl(parsed.toString(), 500);
      isOnion = parsed.hostname.toLowerCase().endsWith('.onion');
    }
  } catch { /* keep the inert placeholder; the row is never polled */ }
  const { rows } = await pool.query(
    `INSERT INTO aegis.darkweb_sources
       (name, kind, url, is_onion, enabled, format, discovered_via, discovered_at)
     VALUES ($1, 'discovery', $2, $3, false, 'html', 'robin', now())
     ON CONFLICT (name) DO UPDATE
       SET url = EXCLUDED.url, is_onion = EXCLUDED.is_onion, discovered_at = now()
     RETURNING id`, [name, url, isOnion]);
  return rows[0].id as string;
}

async function loadWatchTerms(): Promise<Array<{ id: string; kind: string; value: string; severity: string }>> {
  const { rows } = await pool.query(
    `SELECT id::text AS id, kind, value, severity::text AS severity
       FROM aegis.watchlist WHERE enabled = true`);
  return rows;
}

/**
 * Derive hits ONLY from deterministic watchlist matches on returned titles,
 * links and the redacted summary — never from raw page dumps.
 * `matched_value` is the operator's own watchlist term (not scraped content);
 * all untrusted text is redacted before storage.
 */
async function persistDerivedHits(
  sourceId: string,
  results: BridgeResult[],
  summary: string,
  fallbackUrl: string,
): Promise<number> {
  const watch = await loadWatchTerms();
  if (!watch.length) return 0;
  const pairs: Array<{ url: string; m: TextMatch }> = [];
  for (const r of results) {
    const url = redactUrl(r.link, 500);
    for (const m of matchWatchlist(`${r.title ?? ''}\n${url}`, watch)) {
      pairs.push({ url: url || fallbackUrl, m });
    }
  }
  if (summary) {
    for (const m of matchWatchlist(summary, watch)) {
      pairs.push({ url: fallbackUrl, m });
    }
  }
  let inserted = 0;
  for (const { url, m } of pairs.slice(0, 200)) {
    const res = await pool.query(
      `INSERT INTO aegis.darkweb_hits
         (source_id, watchlist_id, url, matched_value, snippet, severity)
       VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::aegis.severity)
       ON CONFLICT (source_id, url, matched_value) DO NOTHING`,
      [sourceId, m.watchlist_id, url, m.matched_value, m.snippet, m.severity]);
    if (res.rowCount) inserted += res.rowCount;
  }
  if (inserted > 0) await raiseAlertsForNewHits();
  return inserted;
}

/**
 * Raise an alert (dedupe-aware) for every darkweb_hit that doesn't yet have one,
 * and link it back via `alert_id`. Uses the shared aegis.raise_alert() so the
 * hit surfaces through the standard engine, live feed, and channels.
 */
async function raiseAlertsForNewHits(): Promise<void> {
  const { rows: pending } = await pool.query(
    `SELECT h.id, h.url, h.matched_value, h.severity, s.name AS source_name
       FROM aegis.darkweb_hits h
       JOIN aegis.darkweb_sources s ON s.id = h.source_id
      WHERE h.alert_id IS NULL
      LIMIT 200`);
  for (const h of pending) {
    const dedupe = `darkweb:${h.matched_value}:${h.url}`;
    const { rows } = await pool.query(
      `SELECT id, is_new FROM aegis.raise_alert(
         NULL, $1, $2, $3::aegis.severity, 'darkweb', 'darkweb_hit', $4, $5, $6::jsonb)`,
      [
        `Dark-web exposure: ${h.matched_value}`,
        `Watchlisted value "${h.matched_value}" was observed on ${h.source_name}.`,
        h.severity,
        h.id,
        dedupe,
        JSON.stringify({ source: h.source_name, url: h.url, matched_value: h.matched_value }),
      ]);
    if (rows[0]?.id) {
      await pool.query('UPDATE aegis.darkweb_hits SET alert_id = $2 WHERE id = $1', [h.id, rows[0].id]);
    }
  }
}
