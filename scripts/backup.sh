#!/usr/bin/env bash
# Backup the ARTEX database (and optionally the data directory) with rotation.
#
# Usage:
#   scripts/backup.sh [--with-data] [--keep N] [--output-dir DIR]
#
#   --with-data    also archive the bind-mounted data/ directory (worker
#                  artifacts, evidence, skills state) as a tar.gz
#   --keep N       number of db dumps to keep (default 14; data archives rotate
#                  to the same count)
#   --output-dir   where to write (default backups/, relative to the repo root)
#   --encrypt      encrypt each archive at rest (age if installed, else gpg) and
#                  remove the plaintext; needs a recipient in
#                  ARTEX_BACKUP_RECIPIENT or --recipient. The database dump holds
#                  sealed LLM keys (useless without keys/secret.key) but also the
#                  llm_records request/response bodies, so encrypt when dumps
#                  leave this host.
#   --recipient R  age/gpg recipient for --encrypt (default $ARTEX_BACKUP_RECIPIENT)
#
# The database dump runs inside the postgres compose service, so no psql client
# is needed on the host. Restore into an empty database:
#   gunzip -c backups/artex-db-<ts>.sql.gz | docker compose exec -T postgres \
#     sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { sed -n '2,16p' "$0" | sed -E 's/^# ?//'; }

KEEP=14
OUTPUT_DIR="backups"
WITH_DATA=0
ENCRYPT=0
RECIPIENT="${ARTEX_BACKUP_RECIPIENT:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP="${2:?}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:?}"; shift 2 ;;
    --with-data) WITH_DATA=1; shift ;;
    --encrypt) ENCRYPT=1; shift ;;
    --recipient) RECIPIENT="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
# 0* rejects 0, which would make prune delete the dump this run just wrote, and
# leading zeros, which $((KEEP + 1)) would read as octal.
case "$KEEP" in (*[!0-9]*|''|0*) echo "--keep must be a positive integer" >&2; exit 2 ;; esac

if [ "$ENCRYPT" -eq 1 ] && [ -z "$RECIPIENT" ]; then
  echo "--encrypt needs a recipient: pass --recipient or set ARTEX_BACKUP_RECIPIENT" >&2
  exit 2
fi

# encrypt_file replaces a plaintext archive with RECIPIENT's ciphertext. age is
# preferred (single recipient, no keyring); gpg with an existing key works too.
encrypt_file() {
  local f="$1"
  [ "$ENCRYPT" -eq 1 ] || { chmod 600 "$f"; return 0; }
  if command -v age >/dev/null 2>&1; then
    age -r "$RECIPIENT" -o "$f.age" "$f" || return 1
    rm -f "$f"; chmod 600 "$f.age"; echo "encrypted -> $f.age"
  elif command -v gpg >/dev/null 2>&1; then
    gpg --yes --batch --quiet --encrypt --recipient "$RECIPIENT" --output "$f.gpg" "$f" || return 1
    rm -f "$f"; chmod 600 "$f.gpg"; echo "encrypted -> $f.gpg"
  else
    echo "neither age nor gpg is installed" >&2
    return 1
  fi
}

# Compose reads .env for credentials; source it for the dump command too.
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi
PGUSER_NAME="${POSTGRES_USER:-artex}"
PGDATABASE_NAME="${POSTGRES_DB:-artex}"

mkdir -p "$OUTPUT_DIR"
# The dump carries llm_records bodies and the data archive carries evidence:
# keep them out of every other account on the host.
chmod 700 "$OUTPUT_DIR"
TS=$(date -u +%Y%m%dT%H%M%SZ)
DB_OUT="$OUTPUT_DIR/artex-db-$TS.sql.gz"
if [ -e "$DB_OUT" ]; then
  echo "refusing to overwrite $DB_OUT" >&2
  exit 1
fi

COMPOSE_CMD=()
detect_compose() {
  local ver
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(docker compose)
    return 0
  elif command -v docker-compose >/dev/null 2>&1; then
    ver="$(docker-compose --version 2>/dev/null || true)"
    if [[ "$ver" =~ version[[:space:]]+v?([2-9]|[1-9][0-9]+)\. ]]; then
      COMPOSE_CMD=(docker-compose)
      return 0
    fi
  fi
  return 1
}
detect_compose || { echo "Compose v2 ('docker compose' or standalone 'docker-compose' v2) not found" >&2; exit 1; }

if ! "${COMPOSE_CMD[@]}" exec -T postgres pg_dump -U "$PGUSER_NAME" "$PGDATABASE_NAME" | gzip > "$DB_OUT"; then
  rm -f "$DB_OUT"
  echo "pg_dump failed (is the stack running?)" >&2
  exit 1
fi
gzip -t "$DB_OUT"
echo "wrote $DB_OUT ($(du -h "$DB_OUT" | cut -f1))"
encrypt_file "$DB_OUT" || { echo "encrypting the database dump failed" >&2; exit 1; }

if [ "$WITH_DATA" -eq 1 ]; then
  DATA_OUT="$OUTPUT_DIR/artex-data-$TS.tar.gz"
  # data/ contains files written by the container (root); unreadable ones make
  # tar exit 2. Fail loudly rather than ship a partial archive.
  # Note: with docker-compose.desktop.yml, data lives in a named Docker volume
  # rather than host ./data; back it up via:
  #   docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data
  # or archive the Compose project's data volume (check names with
  # `docker compose -f docker-compose.yml -f docker-compose.desktop.yml config --volumes`):
  #   docker run --rm -v <project>_data:/from:ro -v "$PWD/backups":/to alpine tar -czf /to/artex-data.tar.gz -C /from .
  if ! tar -czf "$DATA_OUT" data 2>"$OUTPUT_DIR/.tar.err"; then
    rm -f "$DATA_OUT"
    echo "data archive failed (run as root so container-written files are readable):" >&2
    head -5 "$OUTPUT_DIR/.tar.err" >&2
    rm -f "$OUTPUT_DIR/.tar.err"
    exit 1
  fi
  rm -f "$OUTPUT_DIR/.tar.err"
  echo "wrote $DATA_OUT ($(du -h "$DATA_OUT" | cut -f1))"
  encrypt_file "$DATA_OUT" || { echo "encrypting the data archive failed" >&2; exit 1; }
fi

prune() {
  ls -1t "$OUTPUT_DIR"/$1 2>/dev/null | tail -n +$((KEEP + 1)) | while IFS= read -r old; do
    echo "pruning $old"
    rm -f "$old"
  done
}
prune 'artex-db-*.sql.gz*'
[ "$WITH_DATA" -eq 1 ] && prune 'artex-data-*.tar.gz*'
echo "backup complete ($KEEP newest kept)"
