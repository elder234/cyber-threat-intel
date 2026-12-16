import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { pool, withTransaction } from '../db/pool.js';
import { audit } from '../lib/audit.js';
import { fetchJsonWithTimeout, UpstreamError, uuidParam } from '../lib/http.js';

const ANALYZER_URL = process.env.ANALYZER_URL ?? 'http://analyzer:7000';
// Captures are buffered and base64-encoded before analyzer submission; keep a
// bounded ceiling so a single request cannot consume unbounded memory.
const MAX = 256 * 1024 * 1024;
const listQuery = z.object({ limit: z.coerce.number().int().min(1).max(200).default(100) });

const analyzerReport = z.object({
  sha256: z.string().min(1),
  size_bytes: z.number().int().nonnegative(),
  format: z.string().nullable().optional(),
  packet_count: z.number().int().nonnegative().nullable().optional(),
  duration_ms: z.number().int().nonnegative().nullable().optional(),
  interface_count: z.number().int().nonnegative().nullable().optional(),
  top_talkers: z.unknown().optional(),
  protocol_mix: z.unknown().optional(),
  dns_queries: z.unknown().optional(),
  tls_snis: z.unknown().optional(),
  http_hosts: z.unknown().optional(),
  suspicious: z.unknown().optional(),
  ioc_matches: z.unknown().optional(),
  score: z.number().int().min(0),
  summary: z.unknown().optional(),
  findings: z.array(z.object({
    finding_id: z.string().min(1),
    severity: z.enum(['info', 'low', 'medium', 'high', 'critical']),
    title: z.string().min(1),
    detail: z.string().optional().default(''),
  })).default([]),
});

export default async function pcapRoutes(app: FastifyInstance): Promise<void> {
  app.get('/', { preHandler: [app.requirePerms('pcap:read')], schema: { tags: ['pcap'] } }, async (req, reply) => {
    const parsed = listQuery.safeParse(req.query);
    if (!parsed.success) return reply.code(400).send({ error: 'bad_request' });
    const { rows } = await pool.query(
      `SELECT id, sha256, size_bytes, format, packet_count, duration_ms, interface_count,
              top_talkers, protocol_mix, dns_queries, tls_snis, http_hosts, suspicious,
              ioc_matches, score, summary, requested_by, created_at
         FROM aegis.pcap_analyses ORDER BY created_at DESC LIMIT $1`,
      [parsed.data.limit],
    );
    return { data: rows };
  });

  app.get('/:id', { preHandler: [app.requirePerms('pcap:read')], schema: { tags: ['pcap'] } }, async (req, reply) => {
    const params = uuidParam.safeParse(req.params);
    if (!params.success) return reply.code(400).send({ error: 'bad_request' });
    const { rows } = await pool.query(
      `SELECT id, sha256, size_bytes, format, packet_count, duration_ms, interface_count,
              top_talkers, protocol_mix, dns_queries, tls_snis, http_hosts, suspicious,
              ioc_matches, score, summary, requested_by, created_at
         FROM aegis.pcap_analyses WHERE id = $1`,
      [params.data.id],
    );
    if (!rows.length) return reply.code(404).send({ error: 'not_found' });
    const { rows: findings } = await pool.query(
      `SELECT id, finding_id, severity, title, detail, created_at
         FROM aegis.pcap_findings WHERE analysis_id = $1 ORDER BY id`,
      [params.data.id],
    );
    return { ...rows[0], findings };
  });

  app.delete('/:id', { preHandler: [app.requirePerms('pcap:run')], schema: { tags: ['pcap'] } }, async (req, reply) => {
    const params = uuidParam.safeParse(req.params);
    if (!params.success) return reply.code(400).send({ error: 'bad_request' });
    const { rowCount } = await pool.query('DELETE FROM aegis.pcap_analyses WHERE id = $1', [params.data.id]);
    if (!rowCount) return reply.code(404).send({ error: 'not_found' });
    await audit(req, { action: 'pcap.delete', resource: 'pcap_analysis', resourceId: params.data.id });
    return reply.code(204).send();
  });

  app.post('/', { preHandler: [app.requirePerms('pcap:run')], schema: { tags: ['pcap'] } }, async (req, reply) => {
    const file = await (req as any).file({ limits: { fileSize: MAX } });
    if (!file) return reply.code(400).send({ error: 'no_file' });

    let bytes: Buffer;
    try {
      bytes = await file.toBuffer();
    } catch (err) {
      if ((err as { code?: string }).code === 'FST_REQ_FILE_TOO_LARGE') {
        return reply.code(413).send({ error: 'file_too_large' });
      }
      throw err;
    }
    if (file.file.truncated) return reply.code(413).send({ error: 'file_too_large' });
    if (!bytes.length) return reply.code(400).send({ error: 'empty_file' });

    const { rows: iocRows } = await pool.query(
      `SELECT value FROM aegis.iocs WHERE is_active = true AND type IN ('ipv4','ipv6','domain','url') LIMIT 50000`,
    );
    const iocs = iocRows.map((r: { value: string }) => r.value);

    let report: z.infer<typeof analyzerReport>;
    try {
      const raw = await fetchJsonWithTimeout(`${ANALYZER_URL}/analyze/pcap`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ capture_base64: bytes.toString('base64'), iocs }),
        timeoutMs: 120_000,
      });
      const parsed = analyzerReport.safeParse(raw);
      if (!parsed.success) throw new UpstreamError('analyzer returned invalid report');
      report = parsed.data;
    } catch (err) {
      if (err instanceof UpstreamError) return reply.code(502).send({ error: 'analyzer_error', message: err.message });
      return reply.code(502).send({ error: 'analyzer_unavailable' });
    }

    const result = await withTransaction(async (client) => {
      const { rows } = await client.query(
        `INSERT INTO aegis.pcap_analyses
           (sha256, size_bytes, format, packet_count, duration_ms, interface_count,
            top_talkers, protocol_mix, dns_queries, tls_snis, http_hosts, suspicious,
            ioc_matches, score, summary, requested_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
         ON CONFLICT (sha256) DO UPDATE SET
           updated_at = now(),
           size_bytes = EXCLUDED.size_bytes,
           format = EXCLUDED.format,
           packet_count = EXCLUDED.packet_count,
           duration_ms = EXCLUDED.duration_ms,
           interface_count = EXCLUDED.interface_count,
           top_talkers = EXCLUDED.top_talkers,
           protocol_mix = EXCLUDED.protocol_mix,
           dns_queries = EXCLUDED.dns_queries,
           tls_snis = EXCLUDED.tls_snis,
           http_hosts = EXCLUDED.http_hosts,
           suspicious = EXCLUDED.suspicious,
           ioc_matches = EXCLUDED.ioc_matches,
           score = EXCLUDED.score,
           summary = EXCLUDED.summary
         RETURNING id, sha256, score`,
        [
          report.sha256, report.size_bytes, report.format ?? null,
          report.packet_count ?? null, report.duration_ms ?? null, report.interface_count ?? null,
          report.top_talkers ?? null, report.protocol_mix ?? null, report.dns_queries ?? null,
          report.tls_snis ?? null, report.http_hosts ?? null, report.suspicious ?? null,
          report.ioc_matches ?? null, report.score, report.summary ?? null, req.user.sub,
        ],
      );
      const row = rows[0] as { id: string; sha256: string; score: number };
      await client.query('DELETE FROM aegis.pcap_findings WHERE analysis_id = $1', [row.id]);
      for (const f of report.findings) {
        await client.query(
          `INSERT INTO aegis.pcap_findings(analysis_id, finding_id, severity, title, detail)
           VALUES ($1,$2,$3::aegis.severity,$4,$5)`,
          [row.id, f.finding_id, f.severity, f.title, f.detail ?? ''],
        );
      }
      return row;
    });

    await audit(req, { action: 'pcap.analyze', resource: 'pcap_analysis', resourceId: result.id, metadata: { sha256: result.sha256, score: result.score } });
    return result;
  });
}
