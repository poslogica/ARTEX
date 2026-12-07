#!/usr/bin/env bash
# Rebuild and redeploy the hardened stack.
#
# ./update.sh from upstream targets docker-compose.yml alone: it builds
# artex:local and runs `docker compose up -d artex`, which would replace the
# hardened panel with the stock root container. Use this script instead.
#
# Usage: scripts/hardened-update.sh [--pull]
#   --pull   git pull --ff-only before building
set -euo pipefail
cd "$(dirname "$0")/.."

ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
info(){ printf '\033[36m[i]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

COMPOSE=(docker compose
  -f docker-compose.yml
  -f docker-compose.hardened.yml
  -f docker-compose.secrets.yml)
# The egress allowlist is part of this deployment: without it, `up -d` from a
# three-file list leaves the guard running as an orphan while the panel keeps
# egressing unfiltered. EGRESS_MODE=off in .env disables it instead.
if [ -f docker-compose.egress.yml ]; then
  COMPOSE+=(-f docker-compose.egress.yml)
fi
# REA and Ghidra are opt-in and run from their own compose projects on shared
# external networks. Include an overlay (it only joins that network and sets
# the URLs) when its image and network exist; otherwise `up -d` would fail on
# the missing network or leave the panel pointed at nothing.
if [ -f docker-compose.rea.yml ]; then
  if docker image inspect rea:basewarden >/dev/null 2>&1 \
    && docker network inspect rea-mcp >/dev/null 2>&1; then
    COMPOSE+=(-f docker-compose.rea.yml)
  else
    info "REA overlay skipped: build rea:basewarden (basewarden -C ../rea build) and create the rea-mcp network to enable it"
  fi
fi
if [ -f docker-compose.ghidra.yml ]; then
  if docker image inspect basewarden-ghidra-rest:basewarden >/dev/null 2>&1 \
    && docker network inspect ghidra-mcp >/dev/null 2>&1; then
    COMPOSE+=(-f docker-compose.ghidra.yml)
  else
    info "Ghidra overlay skipped: build basewarden-ghidra-rest:basewarden (basewarden -C ../ai-reverse-engineering build) and create the ghidra-mcp network to enable it"
  fi
fi

PULL=0
for arg in "$@"; do
  case "$arg" in
    --pull) PULL=1 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \?//'; exit 0 ;;
    *) die "unknown option: $arg" ;;
  esac
done

[ -f .env ] || die ".env not found; see docs/HARDENED.md"
[ -f docker-compose.secrets.yml ] || die "docker-compose.secrets.yml not found (see docs/HARDENED.md)"
docker compose version >/dev/null 2>&1 || die "docker compose plugin not available"
docker buildx version >/dev/null 2>&1 || die "docker buildx not available (needed by the Dockerfiles)"

grep -q '^ARTEX_RUNNER_TOKEN=.' .env \
  || die "ARTEX_RUNNER_TOKEN missing from .env (see docs/HARDENED.md)"

if [ "$PULL" -eq 1 ]; then
  info "Fetching upstream…"
  git pull --ff-only
fi

info "Building the base panel image (artex:local)…"
docker compose build artex

info "Building the hardened panel image (artex:hardened)…"
"${COMPOSE[@]}" build artex

info "Building the sandbox images…"
docker compose build artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy

info "Recreating the stack (schema migrates on start)…"
"${COMPOSE[@]}" up -d

info "Waiting for health…"
for _ in $(seq 1 30); do
  state=$(docker inspect -f '{{.State.Health.Status}}' artex-artex-1 2>/dev/null || echo starting)
  [ "$state" = "healthy" ] && break
  sleep 2
done
[ "${state:-}" = "healthy" ] || die "panel did not become healthy (docker logs artex-artex-1)"

ok "Hardened stack is healthy → http://localhost:8787"
info "Panel logs: ${COMPOSE[*]} logs -f artex"
