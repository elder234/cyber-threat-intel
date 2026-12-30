# Security Model & Controls

This document describes the controls that keep Aegis CTI's more powerful
features — active web inspection and dark-web monitoring — safe and in scope.
Read it alongside `docs/LEGAL.md` (authorized use) and the AGENTS.md ground
rules.

## Authentication & authorization

- JWT access tokens (short-lived, held in memory client-side) + refresh tokens.
- RBAC with roles `admin`, `analyst`, `viewer`. Permissions are `resource:action`
  strings checked by the `requirePerms(...)` preHandler on every protected route.
- Every mutating action is written to the audit log (`aegis.audit_log`) via the
  shared `audit()` helper, including who did it and against which resource.

Relevant permissions for the newer features:

| Permission        | Grants                                         | Roles                    |
|-------------------|------------------------------------------------|--------------------------|
| `web:scan`        | Launch web (DAST) scans                         | admin, analyst           |
| `watchlist:write` | Create/update/delete dark-web watchlist entries | admin, analyst           |
| `darkweb:run`     | Run discovery/investigations, manage sources    | admin, analyst           |
| `darkweb:read`    | View dark-web sources, hits, investigations     | admin, analyst, viewer   |

## Active web inspection (DAST)

Defense-in-depth, enforced across layers:

1. **Authorization gate (primary control).** Active probes run only against a
   registered asset with `assets.is_authorized = true`, checked in Rust in the
   scanner before the first probe. Ad-hoc targets and unauthorized assets get
   passive inspection only. The API additionally refuses an active web scan that
   has no `assetId`.
2. **Permission gate.** Launching a web scan requires `web:scan`.
3. **Benign payloads only.** Probes send non-destructive detection markers. There
   is no state mutation, no authentication bypass, no destructive HTTP method
   (only safe reads), and no time-based/resource-exhaustion behavior. Requests
   are rate-limited and carry an identifiable user-agent (`aegis-cti-scanner`).
4. **Findings, not exploits.** A finding records that a parameter *appears*
   injectable with supporting evidence; Aegis never escalates or weaponizes it.

If you remove or weaken the authorization gate, you are operating the tool
outside its intended, authorized-use design.

## Dark-web monitoring

1. **Split routing, fail-closed for onions.**
   * `is_onion = true` sources are fetched **exclusively** through the Tor SOCKS
     proxy (`TOR_SOCKS_PROXY=socks5h://tor:9050`). If Tor is unset or down, the
     collector logs and skips them — there is **no clearnet fallback**, so the
     platform's real IP is never leaked to a hidden service. Source health is
     marked `tor_unavailable` rather than blaming the onion itself.
   * `is_onion = false` sources (ransomware.live victim API, WikiLeaks V2 mirror)
     are fetched directly over clearnet from the VPS. These are public defensive
     indexers, not hidden services; be aware that their operators can see the
     VPS IP. `is_onion` is derived from the URL on source create/update and
     cannot be set inconsistently.
   * The default-on `tor` service (`deploy/tor/`) waits for
     `Bootstrapped 100%` before reporting healthy, so a half-bootstrapped Tor is
     never mistaken for a dead source. It publishes **no host ports**.
2. **Read-only.** The collector and the Robin sidecar issue GET requests to
   public pages only. They never authenticate, post, purchase, register, or
   interact.
3. **Redaction on ingest.** Before a hit is persisted, both the Rust collector
   and the API truncate context to a bounded snippet and mask emails and long
   digit runs (card/BIN/SSN-like). Untrusted strings are also scrubbed of
   zero-width/bidi control characters. The database and UI store evidence of
   exposure, not a usable copy of leaked data. Only `matched_value` (the
   operator's own watchlist term) is kept verbatim. Robin's raw scraped page
   bodies (`inv.scraped`) never leave the sidecar.
4. **Curated sources and operator opt-in.** Placeholder onion sources ship
   disabled; operators supply current addresses and opt in per source. Sources
   discovered by Robin are inserted as disabled `discovery` snapshots and must
   be promoted to a manual source and explicitly enabled before polling.
   No illicit-market/transaction sources are seeded.
5. **Polite polling.** Requests are jittered and rate-limited per source, and
   each source has a minimum poll interval, so monitoring is neither abusive nor
   easily fingerprintable.

## Robin headless sidecar (opt-in `--profile robin`)

`deploy/robin/` wraps `apurvsg/robin:latest` with a small internal JSON bridge
(`aegis_bridge.py`, port 8502 on the `aegis` network only). No Streamlit UI, no
published ports, no Docker socket, and a 384 MiB memory cap. Robin's own Tor
daemon waits for `Bootstrapped 100%`; its 16 onion search engines and capped
Tor fetches stay inside that container, while LLM calls go direct (never Tor).

* **Health is honest.** `/api/darkweb/health` reports Tor state, engine
  reachability (`enginesUp/enginesTotal`), and LLM state. `engines_unreachable`
  is surfaced as an outage, never as "no exposure". Health does not call the LLM.
* **Third-party LLM disclosure.** When a model key is set, query refinements,
  candidate result text, and investigation summaries are sent to the configured
  LLM provider. Watchlist terms and organization names can therefore leave the
  host. With no key, `/api/darkweb/search` still performs real Tor/onion-engine
  discovery and deterministic watchlist matching; `/investigate` returns 503.
  Review your provider's terms and data-retention settings before enabling AI.
* **Prompt-injection boundary.** Scraped text from hidden services is untrusted.
  Robin fences and sanitizes it before the model sees it, the bridge never
  returns raw page text, and the API redacts/bounds every summary, snippet,
  source link, and pivot before persistence or display. An LLM cannot modify
  watchlist entries, enable sources, or raise alerts directly — only the
  deterministic watchlist matcher creates `darkweb_hits`.
* **Bridge auth & key isolation.** If `ROBIN_BRIDGE_TOKEN` is set (in `.env`),
  both the bridge and the API require it on every request
  (`X-Aegis-Bridge-Token`). LLM provider keys live in the gitignored
  `.env.robin` (template `.env.robin.example`), which is loaded **only** by the
  `robin` container — never by the API, workers, or collectors.

## Alerting integration

Dark-web hits are raised through the same `aegis.raise_alert()` engine as every
other alert (dedupe-aware), so exposure surfaces on the dashboard live feed and
configured notification channels, and each hit links back to its alert via
`darkweb_hits.alert_id`.

## Operational notes

- Secrets (DB URL, JWT secret, channel webhooks, any API keys) come from the
  environment, never the repo. Rotate any key that is ever committed or exposed.
- Source URLs are visible in the authenticated Dark-web console so operators can
  manage rotating addresses and promote discovered candidates; the routes are
  gated by `darkweb:read` / `darkweb:run` and all mutations are audited.
- Migrations are append-only. Never edit an applied migration; add a new one.
