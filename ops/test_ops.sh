#!/usr/bin/env bash
# Self-tests for ops/backup.sh and ops/migrate_platform_data.sh.
# Run from the repo root: ./ops/test_ops.sh
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
BAK="$HERE/backup.sh"
MIG="$HERE/migrate_platform_data.sh"
FAILS=0

ok()  { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; FAILS=$((FAILS + 1)); }

make_root() {  # $1 = dir
  rm -rf "$1"
  mkdir -p "$1/panel/data" "$1/service/data"
  python3 - "$1" <<'PY'
import sqlite3, sys, pathlib
r = pathlib.Path(sys.argv[1])
for path, table, row in [
    (r/"panel/data/platform.db", "tenants", ("t1", "Rossi Srl")),
    (r/"service/data/nullaosta.db", "consents", ("c1", "authorized")),
]:
    db = sqlite3.connect(path)
    db.execute(f"CREATE TABLE {table} (id TEXT, val TEXT)")
    db.execute(f"INSERT INTO {table} VALUES (?,?)", row)
    db.commit(); db.close()
(r/"service/data/nullaosta.seed").write_text("SEED")
PY
}

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

# 1. happy path: archive mode, restore content, manifest
make_root "$T/root"
PERMESSO_ROOT="$T/root" PERMESSO_BACKUP_DIR="$T/backups" \
  PERMESSO_BACKUP_RETENTION=3 bash "$BAK" >/dev/null
ARC="$(ls -1 "$T"/backups/permesso-*.tar.gz | head -1)"
[[ "$(stat -c %a "$ARC")" == 600 ]] \
  && ok "archive mode 600" || bad "archive mode 600"
mkdir "$T/restore" && tar -xzf "$ARC" -C "$T/restore"
if python3 - "$T/restore" <<'PY'
import sqlite3, sys, pathlib
r = pathlib.Path(sys.argv[1])
assert sqlite3.connect(r/"panel/data/platform.db").execute(
    "select * from tenants").fetchall() == [("t1", "Rossi Srl")]
assert sqlite3.connect(r/"service/data/nullaosta.db").execute(
    "select * from consents").fetchall() == [("c1", "authorized")]
assert (r/"service/data/nullaosta.seed").read_text() == "SEED"
assert (r/"MANIFEST.txt").exists()
PY
then ok "restore content + manifest"; else bad "restore content + manifest"; fi

# 2. a missing DB must fail loud
rm "$T/root/service/data/nullaosta.db"
if PERMESSO_ROOT="$T/root" PERMESSO_BACKUP_DIR="$T/backups" \
     bash "$BAK" >"$T/missing.log" 2>&1; then
  bad "missing DB fails loud"
else
  grep -q "missing database" "$T/missing.log" \
    && ok "missing DB fails loud" || bad "missing DB fails loud"
fi
make_root "$T/root"

# 3. KEEP=0 must be rejected
if PERMESSO_ROOT="$T/root" PERMESSO_BACKUP_DIR="$T/backups" \
     PERMESSO_BACKUP_RETENTION=0 bash "$BAK" >"$T/keep0.log" 2>&1; then
  bad "KEEP=0 rejected"
else
  grep -q "positive integer" "$T/keep0.log" \
    && ok "KEEP=0 rejected" || bad "KEEP=0 rejected"
fi

# 4. rotation with spaces in the backup dir path
SP="$T/backups with space"
mkdir -p "$SP"
for i in 1 2 3 4 5; do
  touch -d "2020-01-0$i" "$SP/permesso-2020010$i-000000.tar.gz"
done
PERMESSO_ROOT="$T/root" PERMESSO_BACKUP_DIR="$SP" \
  PERMESSO_BACKUP_RETENTION=2 bash "$BAK" >/dev/null
COUNT="$(ls -1 "$SP"/permesso-*.tar.gz | wc -l)"
[[ "$COUNT" -eq 2 ]] && ok "spaced dir rotation keeps 2" \
  || bad "spaced dir rotation keeps 2 (got $COUNT)"
ls "$SP"/permesso-*.tar.gz | grep -qv 2020010 \
  && ok "spaced dir keeps the new archive" \
  || bad "spaced dir keeps the new archive"

# 5. migration copies DB + files, leaves no temp, refuses re-run
mkdir -p "$T/root/platform/data"
python3 - "$T" <<'PY'
import sqlite3, sys, pathlib
r = pathlib.Path(sys.argv[1])
db = sqlite3.connect(r/"root/platform/data/platform.db")
db.execute("CREATE TABLE tenants (id TEXT, val TEXT)")
db.execute("INSERT INTO tenants VALUES ('legacy','Old Tenant')")
db.commit(); db.close()
(r/"root/platform/data/keep.txt").write_text("legacy-file")
PY
rm -f "$T/root/panel/data/platform.db"
PERMESSO_ROOT="$T/root" bash "$MIG" >/dev/null
if python3 - "$T/root" <<'PY'
import sqlite3, sys, pathlib
r = pathlib.Path(sys.argv[1])
assert sqlite3.connect(r/"panel/data/platform.db").execute(
    "select * from tenants").fetchall() == [("legacy", "Old Tenant")]
assert (r/"panel/data/keep.txt").read_text() == "legacy-file"
PY
then ok "migration copies DB + files"; else bad "migration copies DB + files"; fi
if ls -a "$T/root/panel/data" | grep -q '\.tmp$'; then
  bad "no temp file left behind"
else
  ok "no temp file left behind"
fi
if PERMESSO_ROOT="$T/root" bash "$MIG" >"$T/mig2.log" 2>&1; then
  bad "migration re-run refused"
else
  grep -q "already exists" "$T/mig2.log" \
    && ok "migration re-run refused" || bad "migration re-run refused"
fi

# 6. no legacy dir -> clean no-op
rm -rf "$T/root/platform"
PERMESSO_ROOT="$T/root" bash "$MIG" >"$T/mig3.log" 2>&1
grep -q "nothing to migrate" "$T/mig3.log" \
  && ok "no legacy dir is a no-op" || bad "no legacy dir is a no-op"

echo "----"
if (( FAILS == 0 )); then echo "ALL OPS TESTS PASSED"; exit 0; fi
echo "$FAILS OPS TEST(S) FAILED"; exit 1