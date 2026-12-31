# Aegis CTI — Cyber Threat Intelligence Platform

Aegis is a modular, containerized Cyber Threat Intelligence (CTI) platform. It aggregates
threat feeds, synchronizes vulnerability databases (NVD/CVE, CISA KEV, EPSS), manages
IOCs and detection rules (YARA/Sigma), runs network/TLS/container scanners, integrates
OSINT sources, and surfaces everything through a real-time SOC dashboard.

> **Legal & ethical scope.** Aegis only queries publicly available data through official
> APIs and only scans assets you are authorized to test. Tor, OSINT, flight and maritime
> modules access **public** sources only and never bypass authentication or access
> controls. See [`docs/SECURITY.md`](docs/SECURITY.md) and [`docs/LEGAL.md`](docs/LEGAL.md).

## Architecture at a glance

```
                         ┌────────────────────────────────────────────┐
                         │                  Nginx                      │
                         │        (TLS termination, reverse proxy)      │
                         └───────────────┬───────────────┬─────────────┘
                                         │               │
                             /api, /ws   │               │  / (static)
                                         ▼               ▼
                        ┌────────────────────────┐   ┌───────────────────┐
                        │   Node.js API (Fastify) │   │  React + TS (SPA)  │
                        │  REST + GraphQL + WS     │   │  Tailwind SOC UI   │
                        │  JWT auth, RBAC, audit   │   └───────────────────┘
                        └───┬─────────┬─────────┬──┘
                            │         │         │
              ┌─────────────┘         │         └───────────────┐
              ▼                       ▼                         ▼
     ┌────────────────┐      ┌────────────────┐        ┌────────────────┐
     │  PostgreSQL 16 │      │    Redis 7     │        │ OpenSearch 2.x │
     │  (system of    │      │ cache / queues │        │  full-text /   │
     │   record)      │      │ / pub-sub      │        │  IOC search    │
     └────────▲───────┘      └───────▲────────┘        └───────▲────────┘
              │                      │                         │
              └──────────┬───────────┴────────────┬────────────┘
                         │                         │
              ┌──────────┴───────────┐  ┌──────────┴────────────┐
              │  Rust workers/scanner │  │  Rust collectors      │
              │  (scanner, ioc-proc,  │  │  (feeds, OSINT pull)   │
              │   background workers) │  │                        │
              └───────────────────────┘  └────────────────────────┘
```

Full diagrams: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Repository layout

```
aegis-cti/
├── docker-compose.yml          # Full local stack
├── .env.example                # All configuration knobs
├── db/                         # Module 13 — PostgreSQL data layer
│   ├── migrations/             # Ordered, idempotent SQL migrations
│   ├── procedures/             # Stored procedures / functions
│   └── seed/                   # Reference data (MITRE tactics, roles)
├── services/
│   ├── api/                    # Module 15 — Node.js API (Fastify, REST+GraphQL)
│   └── rust-core/              # Modules 5/6/9/14 — Rust workspace
│       └── crates/
│           ├── aegis-common/       # Shared types, DB, config, telemetry
│           ├── aegis-scanner/      # Network/port/TLS/HTTP scanner
│           ├── aegis-collectors/   # OSINT + threat-feed collectors
│           ├── aegis-ioc/          # IOC normalization & enrichment
│           ├── aegis-osint/        # OSINT provider integrations
│           ├── aegis-worker/       # Background job runner
│           ├── aegis-container/    # Container security analysis
│           ├── aegis-malware/      # Malware static analysis
│           └── aegis-analyzer/     # Malware analysis HTTP sidecar
├── web/                        # Modules 1/16 — React + TS + Tailwind SOC dashboard
├── deploy/
│   ├── k8s/                    # Kubernetes manifests
│   └── helm/                   # Helm chart
├── .github/workflows/          # CI/CD
└── docs/                       # Documentation
```

## Quick start (local)

```bash
git clone <repo> aegis-cti && cd aegis-cti
cp .env.example .env            # then edit secrets & API keys
# Cloudflare Tunnel — zero open ports: the VPS dials OUT, Cloudflare serves your
# domain on 443. Dashboard-managed setup (no browser login on the VPS):
#   1. Zero Trust → Networks → Tunnels → Create a tunnel (Docker) → copy the token
#   2. Public Hostname: aegisct.elder.tk → HTTP → web:8090
#   3. On the VPS: install the token root-only and point compose at it:
#        install -m 0400 -o 65532 -g 65532 /dev/null /root/.aegis-cloudflared-token
#        printf '%s' '<TUNNEL_TOKEN>' > /root/.aegis-cloudflared-token
#        echo 'CLOUDFLARE_TUNNEL_TOKEN_FILE=/root/.aegis-cloudflared-token' >> .env
#      Or run scripts/setup-tunnel.sh <TUNNEL_TOKEN> [hostname].
#   For CLI-managed tunnels (cert.pem + config.yml), see deploy/cloudflared/config.yml.example.
docker compose up -d            # pulls prebuilt images (no build on the box)
#   Dashboard:  https://yourdomain.com    (put the hostname behind Cloudflare Access)
#   API health: curl https://yourdomain.com/api/health
```

Use `docker compose up -d --build` only when building from source (CI or
`scripts/aegis-registry.sh` publishes the images; a VPS deploy should pull, not
compile).

### Private Docker Hub registry (build-and-pull without GitHub Actions)

`AEGIS_IMAGE_REPO` selects a single **private** Docker Hub repo with five tags
(`:api`, `:rust`, `:web`, `:tor`, `:robin`), fitting the free 1-private-repo plan;
`AEGIS_IMAGE_PREFIX` (default `ghcr.io/elder234`) selects the legacy namespace
layout instead:

```bash
export AEGIS_IMAGE_REPO=<dockerhub-username>/aegis-cti
export DOCKERHUB_USERNAME=<dockerhub-username>
export DOCKERHUB_TOKEN_FILE=/root/.aegis-dockerhub-token   # chmod 600
./scripts/aegis-registry.sh publish   # preflight + build + secret audit + private-repo check + push
./scripts/aegis-registry.sh pull      # on any other host
```

The script enforces zero published host ports, refuses public repos, audits
built images for baked secrets, and uses an ephemeral Docker login so no token is
left in `~/.docker/config.json`. Full setup: [`docs/DOCKERHUB.md`](docs/DOCKERHUB.md).

Migrations run automatically on API startup (see `services/api/src/db/migrate.ts`).
A default admin is seeded from `SEED_ADMIN_EMAIL` / `SEED_ADMIN_PASSWORD`.

### Dark-web monitoring (Tor + optional Robin sidecar)

The slim Tor service (`deploy/tor/`) is **default-on** and waits for
`Bootstrapped 100%` before reporting healthy. `TOR_SOCKS_PROXY=socks5h://tor:9050`
routes every `.onion` collector fetch through Tor; onion sources fail closed with
no clearnet fallback. Two public clearnet indexers (ransomware.live, WikiLeaks
V2) poll directly.

For live onion-engine discovery and AI investigations, opt in to the headless
Robin sidecar (built from `apurvsg/robin:latest`, no Streamlit UI, no published
ports):

```bash
# LLM keys go ONLY into .env.robin (never into .env / API / collectors):
cp .env.robin.example .env.robin   # add one key, or leave blank for search-only
docker compose --profile robin up -d --build
```

The Dark-web console then shows live Tor/engine/LLM health and lets analysts run
search-only discovery (free, no key) or an AI investigation, inspect cited onion
links, and promote operator-approved candidates into `darkweb_sources` (disabled
until enabled). See `docs/SECURITY.md` and `docs/LEGAL.md` before enabling sources
or supplying watchlist terms to a third-party LLM.

On a small (1.9 GiB, no-swap) VPS, Robin is profile-gated to protect the memory
budget. Bring up only the services you need alongside it, e.g.:

```bash
docker compose --profile robin up -d postgres redis api web cloudflared tor collectors robin
```

(omitting `opensearch`, `worker`, `scanner`, and `analyzer`).

## Kubernetes

```bash
# Raw manifests
kubectl apply -f deploy/k8s/

# Or via Helm
helm install aegis deploy/helm/aegis/ --namespace aegis --create-namespace
```

## Build status by module

| # | Module | Status |
|---|--------|--------|
| 13 | PostgreSQL data layer (12 migrations) | ✅ implemented |
| 15 | Node.js API + auth/RBAC + GraphQL + WS | ✅ implemented |
| 14 | Rust workers/job queue | ✅ implemented |
| 5  | Vulnerability scanner (port/TLS/HTTP) | ✅ implemented |
| 2  | Threat intelligence (NVD/CVE/MITRE/EPSS) | ✅ implemented |
| 10 | Threat feed aggregation (7 collectors) | ✅ implemented |
| 3  | OSINT integrations (VT/AbuseIPDB/Shodan/GreyNoise/OTX) | ✅ implemented |
| 6  | Container security (Dockerfile/image/Trivy analysis) | ✅ implemented |
| 9  | Malware static analysis (sidecar) | ✅ implemented |
| 11 | Alert engine + notification channels | ✅ implemented |
| 12 | Unified search (OpenSearch) | ✅ implemented |
| 1/16 | SOC Dashboard + real-time WebSocket | ✅ implemented |
| 17 | Nginx reverse proxy | ✅ implemented |
| 18 | CI/CD + K8s + Helm | ✅ implemented |

## License

See [`LICENSE`](LICENSE). Use responsibly and only against systems you own or are
explicitly authorized to assess.
# cyber-threat-intel
# cyber-threat-intel
