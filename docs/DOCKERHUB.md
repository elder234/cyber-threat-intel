# Publishing Aegis images via private Docker Hub

When GitHub-hosted Actions runners are unavailable (or you simply want a build
path you control), build the images on the VPS and publish them to **private**
Docker Hub repositories. Other hosts then only `pull` — no compilers, no build
context, no source checkout, and no LLM keys on the deploy box.

The same workflow works in CI once runners recover: the `docker-push` job uses
`DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` repository secrets and calls the exact
same script.

## What gets published

Only the 5 images Aegis builds:

| Image | Contents |
|---|---|
| `aegis-cti-api:latest` | Node API + `db/migrations` |
| `aegis-cti-rust:latest` | All four Rust binaries (`worker`, `collectors`, `scanner`, `analyzer`) |
| `aegis-cti-web:latest` | React SPA + nginx reverse proxy |
| `aegis-cti-tor:latest` | Slim, bootstrap-gated Tor SOCKS proxy |
| `aegis-cti-robin:latest` | Headless Robin + internal Aegis bridge |

Third-party base images (`postgres`, `redis`, `cloudflare/cloudflared`) are pulled
directly and **never** re-pushed. `docker compose push` would attempt to push
those too — `scripts/aegis-registry.sh` pushes only the 5 Aegis images.

## Security guarantees

- **Private by default.** Before any push, the script queries the Docker Hub API
  and refuses to push to a public repository (`AEGIS_ALLOW_PUBLIC=1` overrides
  explicitly). It can also create missing repos as private.
- **No secrets in images.** `.env`, `.env.robin`, JWT secrets, DB/Redis
  passwords, the Robin bridge token, and LLM provider keys are **runtime-only**
  compose `env_file`/`environment` values. No Dockerfile copies them or declares
  secret `ARG`s. After every build, `audit` inspects image `Config.Env`,
  `Config.Labels`, build history, and the runtime filesystem for baked secrets.
- **No credentials left on the build host.** `docker login` runs against an
  ephemeral `0700` `DOCKER_CONFIG` directory that is removed on exit; your
  `~/.docker/config.json` is untouched. Store the token itself in a root-only
  `0600` file (or supply `DOCKERHUB_TOKEN` via the environment).
- **Zero open ports.** `check` resolves the compose config and fails if any
  service publishes a host port or uses `network_mode: host`. `tor` and `robin`
  are `expose:`-only on the internal `aegis` bridge; the Cloudflare Tunnel is the
  sole public entrypoint.
- **Least privilege in CI.** The workflow needs only `contents: read` plus the
  two Docker Hub secrets; it no longer requests `packages: write`.

## One-time setup (Docker Hub)

1. Create a personal access token in Docker Hub → **Account Settings → Security →
   New Access Token** with **Read, Write, Delete** scope (Delete is only needed
   if you want the script to auto-create missing private repos; otherwise create
   them by hand in the UI and Read/Write is enough).
2. Create the 5 repositories as **Private**:
   `aegis-cti-api`, `aegis-cti-rust`, `aegis-cti-web`, `aegis-cti-tor`,
   `aegis-cti-robin` (under your username or an organization).
3. On the build host, save the token without putting it in shell history or git:

   ```bash
   install -m 600 /dev/null /root/.aegis-dockerhub-token
   read -rs -p 'Docker Hub token: ' TOKEN && printf '%s' "$TOKEN" > /root/.aegis-dockerhub-token
   unset TOKEN
   ```

## Build + publish from the VPS

```bash
cd /root/cyber-threat-intel
git pull --ff-only

export AEGIS_IMAGE_PREFIX=<dockerhub-username>
export DOCKERHUB_USERNAME=<dockerhub-username>
export DOCKERHUB_TOKEN_FILE=/root/.aegis-dockerhub-token

./scripts/aegis-registry.sh check     # preflight: ports, Dockerfiles, compose
./scripts/aegis-registry.sh publish   # check → build → secret audit → push
```

`publish` builds with `docker compose --profile robin build` locally (the same
build that already works on the VPS), audits each image, verifies repo privacy,
and pushes all 5 tags as `:latest`.

## Pull + start on any host

Every host still needs its own runtime config — images contain **no** secrets:

```bash
cd /root/cyber-threat-intel
cp .env.example .env                  # then set real DB/Redis/JWT/admin secrets
cp .env.robin.example .env.robin      # optional: LLM keys, robin container only

export AEGIS_IMAGE_PREFIX=<dockerhub-username>
export DOCKERHUB_USERNAME=<dockerhub-username>
export DOCKERHUB_TOKEN_FILE=/root/.aegis-dockerhub-token

./scripts/aegis-registry.sh pull
docker compose --profile robin up -d --force-recreate
```

`aegis-robin` is profile-gated; omit `--profile robin` to run without it.

## GitHub Actions (when runners recover)

Add two repository secrets in GitHub → **Settings → Secrets and variables →
Actions**:

- `DOCKERHUB_USERNAME` — the Docker Hub namespace (also used as the image prefix)
- `DOCKERHUB_TOKEN` — the access token above

Then the existing `.github/workflows/ci.yml` `docker-push` job publishes the
private images automatically on every push to `main`.

## Verification

```bash
./scripts/aegis-registry.sh audit     # re-scan local images for baked secrets
docker compose --profile robin config | grep -E 'image:|ports:'
docker inspect "$AEGIS_IMAGE_PREFIX/aegis-cti-api:latest" --format '{{json .Config.Env}}'
docker history --no-trunc "$AEGIS_IMAGE_PREFIX/aegis-cti-api:latest" | head -20
```

Expected: all Aegis images under `$AEGIS_IMAGE_PREFIX`, **no** `ports:` lines,
and no secret-shaped env vars or labels in any image.

## Notes

- Docker Hub rate limits apply to pulls of public base images during a local
  build (`node`, `rust`, `alpine`, `nginx`, `postgres`, `redis`, `cloudflared`,
  `apurvsg/robin`). Once built and pushed, a deploy host only pulls your private
  images plus those public dependencies.
- Private repositories hide Aegis's layers and configuration; the upstream
  `apurvsg/robin:latest` base layer is public, so the use of Robin itself is not
  hidden by a private Aegis image.
- To rotate credentials: revoke the old Docker Hub token, write a new one to
  `/root/.aegis-dockerhub-token` (and update the GitHub secret), then re-run
  `publish`. No image rebuild is required for a token rotation.
