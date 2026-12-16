import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { pool } from '../db/pool.js';
import { audit } from '../lib/audit.js';
import { uuidParam } from '../lib/http.js';

const listQuery = z.object({ limit: z.coerce.number().int().min(1).max(200).default(100) });
const createBody = z.object({ assetId: z.string().uuid() });

export default async function exposureRoutes(app: FastifyInstance): Promise<void> {
  app.get('/', { preHandler: [app.requirePerms('exposure:read')], schema: { tags: ['exposure'] } }, async (req, reply) => {
    const parsed = listQuery.safeParse(req.query);
    if (!parsed.success) return reply.code(400).send({ error: 'bad_request' });
    const { rows } = await pool.query(
      `SELECT id, asset_id, scan_id, proxy_http, proxy_socks, smtp_open_relay, dns_open_resolver,
              weak_auth_services, ioc_overlap, beacon_flows, score, status, created_at, updated_at
         FROM aegis.exposure_audits ORDER BY created_at DESC LIMIT $1`,
      [parsed.data.limit],
    );
    return { data: rows };
  });

  app.get('/assets', { preHandler: [app.requirePerms('exposure:read')], schema: { tags: ['exposure'] } }, async () => {
    const { rows } = await pool.query(
      `SELECT id, kind, value, label, criticality
         FROM aegis.assets WHERE is_authorized = true ORDER BY label NULLS LAST, value`,
    );
    return { data: rows };
  });

  app.get('/:id', { preHandler: [app.requirePerms('exposure:read')], schema: { tags: ['exposure'] } }, async (req, reply) => {
    const params = uuidParam.safeParse(req.params);
    if (!params.success) return reply.code(400).send({ error: 'bad_request' });
    const { rows } = await pool.query(
      `SELECT id, asset_id, scan_id, proxy_http, proxy_socks, smtp_open_relay, dns_open_resolver,
              weak_auth_services, ioc_overlap, beacon_flows, score, status, created_at, updated_at
         FROM aegis.exposure_audits WHERE id = $1`,
      [params.data.id],
    );
    if (!rows.length) return reply.code(404).send({ error: 'not_found' });
    return rows[0];
  });

  app.post('/', { preHandler: [app.requirePerms('exposure:run')], schema: { tags: ['exposure'] } }, async (req, reply) => {
    const parsed = createBody.safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: 'bad_request', details: parsed.error.flatten() });

    const { rows: assets } = await pool.query(
      'SELECT id, value, is_authorized FROM aegis.assets WHERE id = $1',
      [parsed.data.assetId],
    );
    const asset = assets[0];
    if (!asset) return reply.code(404).send({ error: 'asset_not_found' });
    if (!asset.is_authorized) return reply.code(403).send({ error: 'asset_not_authorized' });

    const { rows: scans } = await pool.query(
      `INSERT INTO aegis.scans(asset_id, target, scan_type, status, requested_by)
       VALUES ($1, $2, 'proxy_audit', 'queued', $3) RETURNING id`,
      [asset.id, asset.value, req.user.sub],
    );
    const scanId = scans[0].id as string;
    const { rows: audits } = await pool.query(
      `INSERT INTO aegis.exposure_audits(asset_id, scan_id, status)
       VALUES ($1, $2, 'queued') RETURNING id, status, scan_id`,
      [asset.id, scanId],
    );
    const auditRow = audits[0] as { id: string; status: string; scan_id: string };

    await pool.query(
      `SELECT aegis.enqueue_job('scan.run', $1::jsonb, 'scanner', 3)`,
      [JSON.stringify({ scan_id: scanId, target: asset.value, asset_id: asset.id, scan_type: 'proxy_audit', exposure_id: auditRow.id })],
    );

    await audit(req, { action: 'exposure.audit.create', resource: 'exposure_audit', resourceId: auditRow.id, metadata: { assetId: asset.id, scanId } });
    return reply.code(202).send(auditRow);
  });
}
