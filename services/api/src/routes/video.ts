import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { pool } from '../db/pool.js';
import { audit } from '../lib/audit.js';
import { fetchJsonWithTimeout, UpstreamError, uuidParam } from '../lib/http.js';

const ANALYZER_URL = process.env.ANALYZER_URL ?? 'http://analyzer:7000';
const MAX = 128 * 1024 * 1024;
const listQuery = z.object({ limit: z.coerce.number().int().min(1).max(200).default(100) });
const sourceKinds = ['telegram', 'x', 'facebook', 'snapchat', 'manual'] as const;
const automatableKinds = new Set(['telegram', 'manual']);

const createSource = z.object({
  name: z.string().min(1).max(120),
  kind: z.enum(sourceKinds),
  config: z.record(z.unknown()).default({}),
  enabled: z.boolean().default(false),
  pollIntervalSecs: z.number().int().min(30).max(86_400).default(900),
});
const patchSource = z.object({
  name: z.string().min(1).max(120).optional(),
  enabled: z.boolean().optional(),
  pollIntervalSecs: z.number().int().min(30).max(86_400).optional(),
});
const patchSighting = z.object({ status: z.enum(['new', 'reviewed', 'false_positive', 'actioned']) });
const createSighting = z.object({
  fingerprintId: z.string().uuid(),
  sourceId: z.string().uuid(),
  url: z.string().url().max(2048),
  author: z.string().max(255).optional(),
  snippet: z.string().max(2000).optional(),
  observedAt: z.string().datetime().optional(),
  matchedVia: z.enum(['perceptual', 'exact', 'manual']).default('manual'),
  confidence: z.number().min(0).max(1).default(1),
});

const videoReport = z.object({
  sha256: z.string().min(1),
  md5: z.string().min(1).optional().nullable(),
  size_bytes: z.number().int().nonnegative(),
  duration_ms: z.number().int().nonnegative().nullable().optional(),
  width: z.number().int().nonnegative().nullable().optional(),
  height: z.number().int().nonnegative().nullable().optional(),
  fps: z.number().nonnegative().nullable().optional(),
  codec: z.string().nullable().optional(),
  encoder: z.string().nullable().optional(),
  creation_time: z.string().nullable().optional(),
  gps: z.unknown().nullable().optional(),
  file_type: z.string().nullable().optional(),
  perceptual_frame_hashes: z.array(z.string()).nullable().optional(),
  summary: z.unknown().nullable().optional(),
});

export default async function videoRoutes(app: FastifyInstance): Promise<void> {
  app.get('/fingerprints', { preHandler: [app.requirePerms('video:read')] }, async (req, reply) => {
    const parsed = listQuery.safeParse(req.query);
    if (!parsed.success) return reply.code(400).send({ error: 'bad_request' });
    const { rows } = await pool.query(
      `SELECT id, sha256, md5, size_bytes, duration_ms, width, height, fps, codec, encoder,
              creation_time, gps, file_type, perceptual_frame_hashes, status, summary, created_at
         FROM aegis.video_fingerprints ORDER BY created_at DESC LIMIT $1`,
      [parsed.data.limit],
    );
    return { data: rows };
  });

  app.get('/fingerprints/:id', { preHandler: [app.requirePerms('video:read')] }, async (req, reply) => {
    const params = uuidParam.safeParse(req.params);
    if (!params.success) return reply.code(400).send({ error: 'bad_request' });
    const { rows } = await pool.query(
      `SELECT id, sha256, md5, size_bytes, duration_ms, width, height, fps, codec, encoder,
              creation_time, gps, file_type, perceptual_frame_hashes, status, summary, created_at
         FROM aegis.video_fingerprints WHERE id = $1`,
      [params.data.id],
    );
    if (!rows.length) return reply.code(404).send({ error: 'not_found' });
    const { rows: sightings } = await pool.query(
      `SELECT s.id, s.source_id, v.name AS source, s.url, s.author, s.snippet, s.observed_at,
              s.matched_via, s.confidence, s.status
         FROM aegis.video_sightings s
         JOIN aegis.video_sources v ON v.id = s.source_id
        WHERE s.fingerprint_id = $1 ORDER BY s.observed_at`,
      [params.data.id],
    );
    return { ...rows[0], sightings };
  });

  app.post('/fingerprints', { preHandler: [app.requirePerms('video:run')] }, async (req, reply) => {
    const file = await (req as any).file({ limits: { fileSize: MAX } });
    if (!file) return reply.code(400).send({ error: 'no_file' });

    let bytes: Buffer;
    try {
      bytes = await file.toBuffer();
    } catch (err) {
      if ((err as { code?: string }).code === 'FST_REQ_FILE_TOO_LARGE') return reply.code(413).send({ error: 'file_too_large' });
      throw err;
    }
    if (file.file.truncated) return reply.code(413).send({ error: 'file_too_large' });
    if (!bytes.length) return reply.code(400).send({ error: 'empty_file' });

    let report: z.infer<typeof videoReport>;
    try {
      const raw = await fetchJsonWithTimeout(`${ANALYZER_URL}/analyze/video`, {
        method: 'POST',
        headers: { 'content-type': 'application/octet-stream' },
        body: new Uint8Array(bytes),
        timeoutMs: 180_000,
      });
      const parsed = videoReport.safeParse(raw);
      if (!parsed.success) throw new UpstreamError('analyzer returned invalid report');
      report = parsed.data;
    } catch (err) {
      if (err instanceof UpstreamError) return reply.code(502).send({ error: 'analyzer_error', message: err.message });
      return reply.code(502).send({ error: 'analyzer_unavailable' });
    }

    const { rows } = await pool.query(
      `INSERT INTO aegis.video_fingerprints
         (sha256, md5, size_bytes, duration_ms, width, height, fps, codec, encoder, creation_time, gps, file_type, perceptual_frame_hashes, summary, requested_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
       ON CONFLICT (sha256) DO UPDATE SET updated_at = now()
       RETURNING id, sha256`,
      [
        report.sha256, report.md5 ?? null, report.size_bytes, report.duration_ms ?? null,
        report.width ?? null, report.height ?? null, report.fps ?? null, report.codec ?? null,
        report.encoder ?? null, report.creation_time ?? null, report.gps ?? null,
        report.file_type ?? null, report.perceptual_frame_hashes ?? null,
        report.summary ?? null, req.user.sub,
      ],
    );
    await audit(req, { action: 'video.fingerprint.create', resource: 'video_fingerprint', resourceId: rows[0].id, metadata: { sha256: rows[0].sha256 } });
    return rows[0];
  });

  app.get('/sources', { preHandler: [app.requirePerms('video:read')] }, async () => {
    const { rows } = await pool.query(
      `SELECT id, name, kind, enabled, poll_interval_secs, last_polled_at, health, created_at
         FROM aegis.video_sources ORDER BY name`,
    );
    return { data: rows };
  });

  app.post('/sources', { preHandler: [app.requirePerms('video:run')] }, async (req, reply) => {
    const parsed = createSource.safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: 'bad_request', details: parsed.error.flatten() });
    const b = parsed.data;
    if (!automatableKinds.has(b.kind) && b.enabled) return reply.code(400).send({ error: 'source_not_automatable' });
    const { rows } = await pool.query(
      `INSERT INTO aegis.video_sources(name, kind, config, enabled, poll_interval_secs)
       VALUES ($1,$2,$3,$4,$5)
       RETURNING id, name, kind, enabled, poll_interval_secs, health`,
      [b.name, b.kind, JSON.stringify(b.config), b.enabled, b.pollIntervalSecs],
    );
    await audit(req, { action: 'video.source.create', resource: 'video_source', resourceId: rows[0].id, metadata: { kind: b.kind } });
    return reply.code(201).send(rows[0]);
  });

  app.patch('/sources/:id', { preHandler: [app.requirePerms('video:run')] }, async (req, reply) => {
    const params = uuidParam.safeParse(req.params);
    if (!params.success) return reply.code(400).send({ error: 'bad_request' });
    const parsed = patchSource.safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: 'bad_request', details: parsed.error.flatten() });
    const b = parsed.data;

    const { rows: existing } = await pool.query('SELECT id, kind FROM aegis.video_sources WHERE id = $1', [params.data.id]);
    if (!existing.length) return reply.code(404).send({ error: 'not_found' });
    const kind = existing[0].kind as string;
    if (b.enabled && !automatableKinds.has(kind)) return reply.code(400).send({ error: 'source_not_automatable' });

    const sets: string[] = [];
    const values: unknown[] = [];
    const set = (col: string, val: unknown) => { values.push(val); sets.push(`${col} = $${values.length}`); };
    if (b.name !== undefined) set('name', b.name);
    if (b.enabled !== undefined) set('enabled', b.enabled);
    if (b.pollIntervalSecs !== undefined) set('poll_interval_secs', b.pollIntervalSecs);
    if (!sets.length) return reply.code(400).send({ error: 'no_fields' });
    values.push(params.data.id);
    const { rows } = await pool.query(
      `UPDATE aegis.video_sources SET ${sets.join(', ')} WHERE id = $${values.length}
       RETURNING id, name, kind, enabled, poll_interval_secs, health`,
      values,
    );
    await audit(req, { action: 'video.source.update', resource: 'video_source', resourceId: params.data.id });
    return rows[0];
  });

  app.get('/sightings', { preHandler: [app.requirePerms('video:read')] }, async (req, reply) => {
    const parsed = listQuery.safeParse(req.query);
    if (!parsed.success) return reply.code(400).send({ error: 'bad_request' });
    await raiseVideoAlerts();
    const { rows } = await pool.query(
      `SELECT s.id, s.fingerprint_id, s.source_id, v.name AS source, s.url, s.author, s.snippet,
              s.observed_at, s.matched_via, s.confidence, s.alert_id, s.status
         FROM aegis.video_sightings s
         JOIN aegis.video_sources v ON v.id = s.source_id
        ORDER BY s.observed_at DESC LIMIT $1`,
      [parsed.data.limit],
    );
    return { data: rows };
  });

  app.patch('/sightings/:id', { preHandler: [app.requirePerms('video:run')] }, async (req, reply) => {
    const params = uuidParam.safeParse(req.params);
    if (!params.success) return reply.code(400).send({ error: 'bad_request' });
    const parsed = patchSighting.safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: 'bad_request', details: parsed.error.flatten() });
    const { rows } = await pool.query(
      'UPDATE aegis.video_sightings SET status = $2 WHERE id = $1 RETURNING id, status',
      [params.data.id, parsed.data.status],
    );
    if (!rows.length) return reply.code(404).send({ error: 'not_found' });
    await audit(req, { action: 'video.sighting.update', resource: 'video_sighting', resourceId: params.data.id, metadata: { status: parsed.data.status } });
    return rows[0];
  });

  app.post('/sightings', { preHandler: [app.requirePerms('video:run')] }, async (req, reply) => {
    const parsed = createSighting.safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: 'bad_request', details: parsed.error.flatten() });
    const b = parsed.data;
    const snippet = (b.snippet ?? '').replace(/[\w.+-]+@[\w.-]+/g, '[redacted-email]').slice(0, 240);
    const { rows } = await pool.query(
      `INSERT INTO aegis.video_sightings(fingerprint_id, source_id, url, author, snippet, observed_at, matched_via, confidence)
       VALUES ($1,$2,$3,$4,$5,COALESCE($6::timestamptz, now()),$7,$8)
       ON CONFLICT (source_id, url) DO UPDATE SET observed_at = LEAST(aegis.video_sightings.observed_at, EXCLUDED.observed_at)
       RETURNING id`,
      [b.fingerprintId, b.sourceId, b.url, b.author ?? null, snippet, b.observedAt ?? null, b.matchedVia, b.confidence],
    );
    await audit(req, { action: 'video.sighting.create', resource: 'video_sighting', resourceId: rows[0].id });
    return rows[0];
  });
}

async function raiseVideoAlerts(): Promise<void> {
  const { rows: pending } = await pool.query(
    `SELECT s.id, s.url, s.confidence, f.sha256, v.name AS source
       FROM aegis.video_sightings s
       JOIN aegis.video_fingerprints f ON f.id = s.fingerprint_id
       JOIN aegis.video_sources v ON v.id = s.source_id
      WHERE s.alert_id IS NULL LIMIT 100`,
  );
  for (const s of pending) {
    const { rows } = await pool.query(
      `SELECT id FROM aegis.raise_alert(NULL,$1,$2,'high'::aegis.severity,'video','video_sighting',$3,$4,$5::jsonb)`,
      [
        `Video sighting: ${String(s.sha256).slice(0, 12)}`,
        `Registered video observed on ${s.source}.`,
        s.id,
        `video:${s.id}`,
        JSON.stringify({ url: s.url, confidence: s.confidence }),
      ],
    );
    if (rows[0]?.id) {
      await pool.query('UPDATE aegis.video_sightings SET alert_id = $2 WHERE id = $1', [s.id, rows[0].id]);
    }
  }
}
