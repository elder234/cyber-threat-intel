-- ═════════════════════════════════════════════════════════════════════════════
-- Aegis CTI — Migration 0020: Robin AI investigation sidecar
-- ═════════════════════════════════════════════════════════════════════════════
-- Adds persistence for headless Robin investigations (refined query, redacted
-- grounded summary, cited onion sources, pivots, search-engine stats) and lets
-- operators manage dark-web sources — including candidate onion links discovered
-- by Robin — without direct DB access.
--
-- Safety invariants:
--   * Discovered sources are inserted DISABLED. An operator must review and
--     explicitly enable a source before the Rust collector ever polls it.
--   * Raw scraped page bodies are NEVER stored; only bounded, redacted summaries
--     and cited titles/links.
--   * A new `darkweb:run` permission gates investigation runs and source edits.
-- ═════════════════════════════════════════════════════════════════════════════
SET search_path TO aegis, public;

CREATE TABLE IF NOT EXISTS aegis.darkweb_investigations (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  query         text NOT NULL,
  refined_query text,
  preset        text NOT NULL DEFAULT 'threat_intel',
  status        text NOT NULL DEFAULT 'ok',
  model         text,
  summary       text NOT NULL DEFAULT '',       -- redacted + bounded by the API
  sources       jsonb NOT NULL DEFAULT '[]'::jsonb,  -- [{title, link}] only
  pivots        text[] NOT NULL DEFAULT '{}',
  search_stats  jsonb NOT NULL DEFAULT '{}'::jsonb,
  requested_by  uuid REFERENCES aegis.users(id) ON DELETE SET NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_darkweb_investigations_created
  ON aegis.darkweb_investigations(created_at DESC);
SELECT aegis.attach_updated_at('aegis.darkweb_investigations');

-- Track how a source entered the table and allow the 'discovery' synthetic row
-- that links Robin search results to `darkweb_hits` (read-only, never polled).
ALTER TABLE aegis.darkweb_sources
  ADD COLUMN IF NOT EXISTS discovered_via text NOT NULL DEFAULT 'manual';
ALTER TABLE aegis.darkweb_sources
  ADD COLUMN IF NOT EXISTS discovered_at timestamptz;
ALTER TABLE aegis.darkweb_sources
  DROP CONSTRAINT IF EXISTS darkweb_sources_kind_check;
ALTER TABLE aegis.darkweb_sources
  ADD CONSTRAINT ck_darkweb_sources_kind
  CHECK (kind IN ('leak_site', 'paste', 'forum', 'discovery'));
ALTER TABLE aegis.darkweb_sources
  DROP CONSTRAINT IF EXISTS ck_darkweb_sources_discovered_via;
ALTER TABLE aegis.darkweb_sources
  ADD CONSTRAINT ck_darkweb_sources_discovered_via
  CHECK (discovered_via IN ('manual', 'robin'));
ALTER TABLE aegis.darkweb_sources
  DROP CONSTRAINT IF EXISTS ck_darkweb_sources_discovery_disabled;
-- A Robin discovery row is a snapshot of search results, not a live endpoint.
ALTER TABLE aegis.darkweb_sources
  ADD CONSTRAINT ck_darkweb_sources_discovery_disabled
  CHECK (discovered_via <> 'robin' OR enabled = false);

COMMENT ON COLUMN aegis.darkweb_sources.discovered_via IS
  'manual = operator-supplied URL; robin = synthetic snapshot from AI discovery (never polled).';

-- ── Permission ───────────────────────────────────────────────────────────────
INSERT INTO aegis.permissions(code, description) VALUES
  ('darkweb:run', 'Run dark-web discovery/investigations and manage sources')
ON CONFLICT (code) DO NOTHING;

INSERT INTO aegis.role_permissions(role_id, permission_id)
SELECT r.id, p.id FROM aegis.roles r JOIN aegis.permissions p ON true
WHERE r.name IN ('admin', 'analyst') AND p.code = 'darkweb:run'
ON CONFLICT DO NOTHING;
