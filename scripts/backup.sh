#!/bin/sh
# Zero-downtime online SQLite backup for Mini PC Docker deployments.
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

BACKUP_DIR="${1:-${BACKUP_DIR:-./backups}}"
STAMP="$(date +%F-%H%M)"
mkdir -p "$BACKUP_DIR"

cleanup() {
    rm -f data/tmp/backup.db
}
trap cleanup EXIT

# Online consistent SQLite snapshot (WAL-safe, zero container downtime)
docker compose exec -T -u pwuser nessus-report \
  python -c "import sqlite3; s=sqlite3.connect('/data/app.db', timeout=30.0); d=sqlite3.connect('/data/tmp/backup.db', timeout=30.0); s.backup(d, pages=500); d.close(); s.close()"

TAR_ARGS=""
if [ -f .env ]; then
    TAR_ARGS=".env"
else
    echo "Warning: .env not found; backup omits SECRET_KEY." >&2
fi

if [ -d data/assets ]; then
    tar czf "$BACKUP_DIR/nessus-report-$STAMP.tgz" $TAR_ARGS -C data assets -C tmp backup.db
else
    tar czf "$BACKUP_DIR/nessus-report-$STAMP.tgz" $TAR_ARGS -C data/tmp backup.db
fi

# Retain 14 days locally
find "$BACKUP_DIR" -name 'nessus-report-*.tgz' -mtime +14 -delete
echo "Backup created: $BACKUP_DIR/nessus-report-$STAMP.tgz"
