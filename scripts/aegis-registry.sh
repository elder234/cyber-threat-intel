#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Aegis CTI — build / publish / pull images via a PRIVATE registry.
# Works without GitHub Actions runners (build on the VPS, push to Docker Hub,
# then pull the same immutable images on any other host).
#
# Security guarantees enforced by this script:
#   * ZERO published host ports in the resolved compose config.
#   * No secret files in build contexts, Dockerfile COPY/ARG lines, or built
#     image env/labels/filesystem.
#   * Docker Hub repos must be PRIVATE (set AEGIS_ALLOW_PUBLIC=1 to override).
#   * Registry credentials never touch ~/.docker/config.json: login happens in
#     an ephemeral, 0700 DOCKER_CONFIG that is deleted on exit.
#
# Usage (single PRIVATE repo — recommended for Docker Hub free plan):
#   export AEGIS_IMAGE_REPO=<dockerhub-username>/aegis-cti
#   export DOCKERHUB_USERNAME=<dockerhub-username>
#   export DOCKERHUB_TOKEN_FILE=/root/.aegis-dockerhub-token   # chmod 600
#   ./scripts/aegis-registry.sh check|build|publish|push|pull|audit|env
#
# Or one private repo per image (Docker Hub paid / other registry):
#   export AEGIS_IMAGE_PREFIX=<dockerhub-username>
#
# A personal access token (Read/Write/Delete scope) can be supplied as
# DOCKERHUB_TOKEN or DOCKERHUB_TOKEN_FILE. See docs/DOCKERHUB.md.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

IMAGE_REPO="${AEGIS_IMAGE_REPO:-}"
PREFIX="${AEGIS_IMAGE_PREFIX:-ghcr.io/elder234}"
if [[ -n "$IMAGE_REPO" ]]; then
  # Single private repo with 5 tags (:api, :rust, :web, :tor, :robin).
  # Keep compose's per-service image overrides in sync with the tags we push.
  export AEGIS_API_IMAGE="${IMAGE_REPO}:api"
  export AEGIS_RUST_IMAGE="${IMAGE_REPO}:rust"
  export AEGIS_WEB_IMAGE="${IMAGE_REPO}:web"
  export AEGIS_TOR_IMAGE="${IMAGE_REPO}:tor"
  export AEGIS_ROBIN_IMAGE="${IMAGE_REPO}:robin"
  IMAGES=("$AEGIS_API_IMAGE" "$AEGIS_RUST_IMAGE" "$AEGIS_WEB_IMAGE" "$AEGIS_TOR_IMAGE" "$AEGIS_ROBIN_IMAGE")
  PRIVATE_REPOS=("$IMAGE_REPO")
  HUB_NS="${IMAGE_REPO%%/*}"
else
  IMAGES=(
    "${PREFIX}/aegis-cti-api:latest"
    "${PREFIX}/aegis-cti-rust:latest"
    "${PREFIX}/aegis-cti-web:latest"
    "${PREFIX}/aegis-cti-tor:latest"
    "${PREFIX}/aegis-cti-robin:latest"
  )
  PRIVATE_REPOS=("${IMAGES[@]%%:*}")
  HUB_NS="${PREFIX#docker.io/}"
  HUB_NS="${HUB_NS%%/*}"
fi
DOCKERFILES=(
  services/api/Dockerfile
  services/rust-core/Dockerfile
  web/Dockerfile
  deploy/tor/Dockerfile
  deploy/robin/Dockerfile
)

log()  { printf '[aegis-registry] %s\n' "$*"; }
fail() { printf '[aegis-registry] ERROR: %s\n' "$*" >&2; exit 1; }

is_dockerhub() {
  # Docker Hub images are "<namespace>/<repo>"; GHCR is "ghcr.io/<org>".
  [[ -n "$IMAGE_REPO" || "$PREFIX" != */* || "$PREFIX" == docker.io/* ]]
}

load_token() {
  local f
  if [[ -n "${DOCKERHUB_TOKEN_FILE:-}" ]]; then
    f="$DOCKERHUB_TOKEN_FILE"
    [[ -f "$f" ]] || fail "token file not found: $f"
    local mode
    mode="$(stat -c '%a' "$f")"
    (( 8#$mode & 8#077 )) && fail "token file $f is group/world readable (mode $mode); chmod 600 it"
    DOCKERHUB_TOKEN="$(tr -d '\r\n' < "$f")"
  fi
  is_dockerhub || return 0
  DOCKERHUB_USERNAME="${DOCKERHUB_USERNAME:-$HUB_NS}"
  [[ -n "${DOCKERHUB_TOKEN:-}" ]] || fail "DOCKERHUB_TOKEN or DOCKERHUB_TOKEN_FILE is required for Docker Hub"
}

# Ephemeral Docker config: credentials are never persisted on this host.
# Runs the named function (with args) inside a temporary DOCKER_CONFIG.
with_hub_login() {
  local fn="$1"; shift
  load_token
  if ! is_dockerhub; then
    "$fn" "$@"
    return
  fi
  # Global so the EXIT trap can still see it after this function returns.
  AEGIS_TMP_DOCKER_CONFIG="$(mktemp -d)"
  chmod 700 "$AEGIS_TMP_DOCKER_CONFIG"
  trap 'rm -rf "${AEGIS_TMP_DOCKER_CONFIG:-}"' EXIT
  printf '%s' "$DOCKERHUB_TOKEN" | DOCKER_CONFIG="$AEGIS_TMP_DOCKER_CONFIG" docker login docker.io \
    -u "$DOCKERHUB_USERNAME" --password-stdin >/dev/null
  DOCKER_CONFIG="$AEGIS_TMP_DOCKER_CONFIG" "$fn" "$@"
}

check_compose() {
  [[ -f .env ]] || fail ".env is missing (cp .env.example .env and fill in secrets first)"
  command -v python3 >/dev/null || fail "python3 is required for compose config checks"
  local cfg
  cfg="$(docker compose --profile robin config --format json)"
  printf '%s' "$cfg" | python3 -c '
import json, sys
cfg = json.load(sys.stdin)
bad = []
for name, svc in cfg.get("services", {}).items():
    ports = svc.get("ports") or []
    net_mode = svc.get("network_mode", "")
    if ports or net_mode == "host":
        bad.append(f"{name}: ports={ports} network_mode={net_mode}")
if bad:
    print("Published host ports / host networking forbidden:\n  " + "\n  ".join(bad), file=sys.stderr)
    sys.exit(1)
print("compose: zero published host ports, no host networking")
'
}

check_build_inputs() {
  local cfg
  cfg="$(docker compose --profile robin config --format json)"
  for df in "${DOCKERFILES[@]}"; do
    [[ -f "$df" ]] || fail "missing Dockerfile: $df"
    if grep -nEi 'ARG[[:space:]]+.*(SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|BRIDGE)' "$df"; then
      fail "$df declares a secret build ARG (secrets must be runtime-only)"
    fi
    if grep -nEi 'COPY.*(\.env|credential.*\.json|\.pem|\.key)([^.]|$)' "$df"; then
      fail "$df copies a secret file"
    fi
    # A broad COPY . . is only safe if the build context contains no secrets.
    if grep -nEqi 'COPY[[:space:]]+(\.|(\.\.?/)?\*)[[:space:]]|ADD[[:space:]]+(\.|(\.\.?/)?\*)[[:space:]]' "$df"; then
      local ctx
      ctx="$(printf '%s' "$cfg" | python3 -c '
import json, os, sys
df = os.path.abspath(sys.argv[1])
cfg = json.load(sys.stdin)
for svc in cfg.get("services", {}).values():
    b = svc.get("build")
    if not b: continue
    ctx = os.path.abspath(b["context"])
    d = os.path.abspath(os.path.join(ctx, b.get("dockerfile", "Dockerfile")))
    if d == df:
        print(ctx)
        break
' "$df" "$ROOT")"
      [[ -n "$ctx" && -d "$ctx" ]] || fail "cannot resolve build context for $df"
      local found
      found="$(find "$ctx" -type f \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name '*.key' -o -name '*credential*.json' \) \
        ! -name '*.example' -print -quit)"
      [[ -z "$found" ]] || fail "broad COPY in $df would include secret file: $found"
    fi
  done
  log "Dockerfiles: no secret ARGs/COPY; broad-COPY contexts are secret-free"
}

check_private_repos() {
  is_dockerhub || return 0
  load_token
  if [[ "${AEGIS_ALLOW_PUBLIC:-0}" == "1" ]]; then
    log "WARNING: AEGIS_ALLOW_PUBLIC=1 — public Docker Hub repos explicitly allowed"
    return 0
  fi
  local ns="${DOCKERHUB_USERNAME}"
  local api="https://hub.docker.com/v2/repositories/${ns}"
  local repo name code body resp jwt
  resp="$(mktemp)"
  # PATs cannot be used directly as Bearer tokens on the Hub API; exchange the
  # PAT for a short-lived JWT first (POST /v2/auth/token).
  code="$(curl -sS -o "$resp" -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' \
    -d "{\"identifier\":\"${ns}\",\"secret\":\"${DOCKERHUB_TOKEN}\"}" \
    'https://hub.docker.com/v2/auth/token')" || fail "Docker Hub authentication request failed"
  [[ "$code" == "200" ]] || fail "Docker Hub authentication failed (${code}): $(head -c 200 "$resp")"
  jwt="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["access_token"])' "$resp")" \
    || fail "Docker Hub auth response missing access_token"
  for repo in "${PRIVATE_REPOS[@]}"; do
    name="${repo##*/}"; name="${name%%:*}"
    code="$(curl -sS -o "$resp" -w '%{http_code}' \
      -H "Authorization: Bearer ${jwt}" "${api}/${name}/")" \
      || fail "Docker Hub API request failed for ${ns}/${name}"
    body="$(cat "$resp")"
    if [[ "$code" == "404" ]]; then
      # Attempt to create the repo as PRIVATE; if the token lacks scope, give
      # the exact dashboard steps instead of pushing to an auto-created public repo.
      code="$(curl -sS -o "$resp" -w '%{http_code}' \
        -X POST -H "Authorization: Bearer ${jwt}" \
        -H 'Content-Type: application/json' \
        -d "{\"name\":\"${name}\",\"namespace\":\"${ns}\",\"is_private\":true,\"description\":\"Aegis CTI private image\"}" \
        "https://hub.docker.com/v2/namespaces/${ns}/repositories")" || true
      body="$(cat "$resp" 2>/dev/null || true)"
      [[ "$code" == "201" ]] || fail "private repo ${ns}/${name} does not exist (${code}: ${body:0:200}); create it as PRIVATE at https://hub.docker.com/repository/create?name=${name}, or free up your 1-private-repo allowance"
      log "created private repo ${ns}/${name}"
      continue
    fi
    [[ "$code" == "200" ]] || fail "Docker Hub API ${code} for ${ns}/${name}: ${body:0:300}"
    printf '%s' "$body" | python3 -c '
import json, sys
d = json.load(sys.stdin)
if not d.get("is_private"):
    print("refusing to push to PUBLIC repo; make it private in Docker Hub settings first", file=sys.stderr)
    sys.exit(1)
' || fail "repo ${ns}/${name} is public"
  done
  rm -f "$resp"
  log "Docker Hub: all ${#PRIVATE_REPOS[@]} repos confirmed PRIVATE"
}

audit_images() {
  local img env_json labels_json hist
  for img in "${IMAGES[@]}"; do
    docker image inspect "$img" >/dev/null 2>&1 || fail "image not built locally: $img"
    env_json="$(docker image inspect --format '{{json .Config.Env}}' "$img")"
    labels_json="$(docker image inspect --format '{{json .Config.Labels}}' "$img")"
    printf '%s\n%s\n' "$env_json" "$labels_json" | python3 -c '
import json, re, sys
pat = re.compile(r"(JWT_|PASSWORD|SECRET|TOKEN|API_KEY|_KEY=|DATABASE_URL|REDIS_URL|ROBIN_BRIDGE|OPENAI|ANTHROPIC|GEMINI)", re.I)
safe = {"NODE_ENV", "RUST_LOG", "SQLX_OFFLINE", "TZ", "LOG_LEVEL", "PATH", "HOSTNAME", "HOME"}
for line in sys.stdin:
    try: d = json.loads(line)
    except Exception: continue
    if isinstance(d, list):
        for item in d:
            k, _, v = item.partition("=")
            if v and k not in safe and pat.search(k):
                print(f"secret-looking ENV in image: {k}", file=sys.stderr); sys.exit(1)
    elif isinstance(d, dict):
        for k, v in d.items():
            if v and pat.search(k) or (isinstance(v, str) and pat.search(v)):
                print(f"secret-looking label in image: {k}", file=sys.stderr); sys.exit(1)
'
    hist="$(docker history --no-trunc "$img")"
    if printf '%s' "$hist" | grep -Eq '(COPY|ADD).*(\.env(\.(robin|local|production|dev|registry))?([[:space:]/"'"'"']|$)|credential.*\.json|\.pem|\.key)|ARG[[:space:]]+.*(SECRET|TOKEN|PASSWORD|API_KEY)'; then
      fail "image history of $img shows a secret COPY/ADD or build ARG"
    fi
    # Runtime filesystem check inside the image (entrypoint overridden, never started as a service).
    docker run --rm --entrypoint /bin/sh "$img" -c '
      for p in /.env /.env.robin /app/.env /app/.env.robin /etc/.env /.docker/config.json /root/.docker/config.json; do
        [ -e "$p" ] && { echo "secret file baked in image: $p" >&2; exit 1; }
      done
      exit 0
    ' || fail "image $img contains a secret file"
    log "audited $img (no secrets in env/labels/history/filesystem)"
  done
}

check() {
  check_compose
  check_build_inputs
}

cmd_build() {
  check
  docker compose --profile robin build "$@"
  audit_images
}

push_images() {
  check_private_repos
  local img
  for img in "${IMAGES[@]}"; do docker push "$img"; done
}

do_pull() {
  docker compose --profile robin pull
}

cmd_publish() {
  check
  docker compose --profile robin build
  audit_images
  with_hub_login push_images
  log "published ${#IMAGES[@]} images: ${IMAGES[*]}"
}

cmd_push() {
  check
  audit_images
  with_hub_login push_images
  log "pushed ${#IMAGES[@]} images: ${IMAGES[*]}"
}

cmd_pull() {
  with_hub_login do_pull
}

cmd_audit() { audit_images; }

# Print the per-service image coordinates so `docker compose up` outside this
# script uses the same images (append to .env once on each host).
cmd_env() {
  printf '# Aegis images (generated by scripts/aegis-registry.sh env)\n'
  printf 'AEGIS_API_IMAGE=%s\n'   "${AEGIS_API_IMAGE:-${PREFIX}/aegis-cti-api:latest}"
  printf 'AEGIS_RUST_IMAGE=%s\n'  "${AEGIS_RUST_IMAGE:-${PREFIX}/aegis-cti-rust:latest}"
  printf 'AEGIS_WEB_IMAGE=%s\n'   "${AEGIS_WEB_IMAGE:-${PREFIX}/aegis-cti-web:latest}"
  printf 'AEGIS_TOR_IMAGE=%s\n'   "${AEGIS_TOR_IMAGE:-${PREFIX}/aegis-cti-tor:latest}"
  printf 'AEGIS_ROBIN_IMAGE=%s\n' "${AEGIS_ROBIN_IMAGE:-${PREFIX}/aegis-cti-robin:latest}"
}

case "${1:-}" in
  check)   check ;;
  build)   shift; cmd_build "$@" ;;
  publish) cmd_publish ;;
  push)    cmd_push ;;
  pull)    cmd_pull ;;
  audit)   cmd_audit ;;
  env)     cmd_env ;;
  *)       sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
