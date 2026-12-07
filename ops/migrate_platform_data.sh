#!/usr/bin/env bash
# One-shot migration: legacy platform/data -> panel/data.
#
# The compose stack used to mount ./platform/data; the panel now lives
# in ./panel. Run this ONCE after pulling a version whose compose
# mounts ./panel/data, with the panel container stopped:
#
#   docker compose stop permesso-platform
#   PERMESSO_ROOT=/opt/permesso ./ops/migrate_platform_data.sh
#   docker compose up -d
#
# Refuses to overwrite an existing DB. Safe to re-run (no-op when the
# legacy dir is gone or empty).
set -euo pipefail
umask 077

ROOT="${PERMESSO_ROOT:-/opt/permesso}"
LEGACY="$ROOT/platform/data"
TARGET="$ROOT/panel/data"

log() { printf '%s %s\n' "$(date '+%F %T')" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

command -v python3 >/dev/null || die "python3 not found"
[[ -d "$LEGACY" ]] || { log "no legacy $LEGACY — nothing to migrate"; exit 0; }
mkdir -p "$TARGET"

shopt -s nullglob
dbs=("$LEGACY"/*.db)
((${#dbs[@]})) || { log "no .db files in $LEGACY — nothing to migrate"; exit 0; }

for db in "${dbs[@]}"; do
  base="$(basename "$db")"
  [[ -e "$TARGET/$base" ]] && die \
    "$TARGET/$base already exists — move it aside before migrating"
  # write to a temp name and rename atomically: a crash mid-backup
  # must never leave a torn DB at the final path (the overwrite
  # refusal would then protect the torn file)
  tmp_db="$TARGET/.$base.tmp"
  rm -f "$tmp_db"
  python3 - "$db" "$tmp_db" <<'PY'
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
  mv -f "$tmp_db" "$TARGET/$base"
  log "migrated $base"
done

# non-DB files (seed/keys/artifacts), excluding SQLite sidecars
(cd "$LEGACY" && tar cf - \
    --exclude='*.db' --exclude='*.db-wal' --exclude='*.db-shm' .) \
  | (cd "$TARGET" && tar xf -)

log "migration complete. Verify the panel, then remove $LEGACY"
