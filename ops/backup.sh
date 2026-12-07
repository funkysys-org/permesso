#!/usr/bin/env bash
# Permesso backup — consistent SQLite snapshots + data dirs, rotated.
#
# The panel and consent-authority databases are copied with SQLite's
# online backup API (a plain `cp` of a live DB can capture a torn
# state), the rest of the data dirs (including nullaosta.seed, the
# consent authority's private key) is archived as-is. Archives are
# mode 600: they contain that seed.
#
# Env:
#   PERMESSO_ROOT             repo/compose dir (default /opt/permesso)
#   PERMESSO_BACKUP_DIR       archive dir     (default /var/backups/permesso)
#   PERMESSO_BACKUP_RETENTION archives to keep (default 14)
set -euo pipefail
umask 077

ROOT="${PERMESSO_ROOT:-/opt/permesso}"
DEST="${PERMESSO_BACKUP_DIR:-/var/backups/permesso}"
KEEP="${PERMESSO_BACKUP_RETENTION:-14}"
STAMP="$(date +%Y%m%d-%H%M%S)"
ARCHIVE="$DEST/permesso-$STAMP.tar.gz"

log() { printf '%s %s\n' "$(date '+%F %T')" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

command -v python3 >/dev/null || die "python3 not found"
[[ "$KEEP" =~ ^[1-9][0-9]*$ ]] || die \
  "PERMESSO_BACKUP_RETENTION must be a positive integer (got '$KEEP')"
[[ -d "$ROOT/panel/data" ]]   || die "missing $ROOT/panel/data"
[[ -d "$ROOT/service/data" ]] || die "missing $ROOT/service/data"
mkdir -p "$DEST"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/permesso-backup.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

snapshot_dir() {  # $1 = source data dir, $2 = destination
  mkdir -p "$2"
  (cd "$1" && tar cf - \
      --exclude='*.db' --exclude='*.db-wal' --exclude='*.db-shm' .) \
    | (cd "$2" && tar xf -)
}

snapshot_db() {  # $1 = source .db, $2 = destination .db
  # fail loud: a backup that silently lacks a database is worse than
  # no backup (wrong PERMESSO_ROOT, vanished volume, ...)
  [[ -f "$1" ]] || die "missing database: $1"
  python3 - "$1" "$2" <<'PY'
import sqlite3, sys
src, dst = sys.argv[1], sys.argv[2]
s = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
d = sqlite3.connect(dst)
try:
    with d:
        s.backup(d)
finally:
    d.close()
    s.close()
PY
}

snapshot_dir "$ROOT/panel/data"   "$TMP/panel/data"
snapshot_dir "$ROOT/service/data" "$TMP/service/data"
snapshot_db  "$ROOT/panel/data/platform.db"  "$TMP/panel/data/platform.db"
snapshot_db  "$ROOT/service/data/nullaosta.db" "$TMP/service/data/nullaosta.db"

{
  echo "permesso backup $STAMP"
  echo "host: $(hostname)"
  echo "root: $ROOT"
  echo "files:"
  (cd "$TMP" && find . -type f | sort)
} > "$TMP/MANIFEST.txt"

tar -czf "$ARCHIVE" -C "$TMP" .
gzip -t "$ARCHIVE"
tar -tzf "$ARCHIVE" >/dev/null
chmod 600 "$ARCHIVE"

# rotate: keep the newest $KEEP archives
find "$DEST" -maxdepth 1 -name 'permesso-*.tar.gz' -printf '%T@ %p\n' \
  | sort -nr | tail -n +"$((KEEP + 1))" | cut -d' ' -f2- \
  | xargs -r -d '\n' rm -f --

log "OK $ARCHIVE ($(du -h "$ARCHIVE" | cut -f1), keeping $KEEP)"
