# Permesso ops

## Backup (cron)

`backup.sh` snapshots both SQLite databases with the online backup
API (a plain `cp` of a live DB can tear), archives the rest of the
data dirs (including `nullaosta.seed`, the consent authority's
private key), and rotates.

Install on the compose host (default paths assume the repo lives in
`/opt/permesso`):

```bash
sudo install -m 644 ops/permesso-backup.cron /etc/cron.d/permesso-backup
sudo chmod 700 ops/backup.sh
sudo /opt/permesso/ops/backup.sh        # first run now
ls -l /var/backups/permesso/            # verify the archive
```

Archives are `permesso-YYYYMMDD-HHMMSS.tar.gz`, mode 600, newest 14
kept (override with `PERMESSO_BACKUP_RETENTION`).

## Restore

```bash
cd /opt/permesso && docker compose stop
sudo tar -xzf /var/backups/permesso/permesso-<stamp>.tar.gz -C /tmp/restore
sudo cp -a /tmp/restore/panel/data/.   /opt/permesso/panel/data/
sudo cp -a /tmp/restore/service/data/. /opt/permesso/service/data/
docker compose up -d
```

## Legacy data migration (one shot)

If an old `./platform/data` directory exists from before the
platform→panel rename:

```bash
cd /opt/permesso
docker compose stop permesso-platform
PERMESSO_ROOT=/opt/permesso ./ops/migrate_platform_data.sh
docker compose up -d
# verify tenants/scans in the panel, then:
rm -rf /opt/permesso/platform
```

The script refuses to overwrite an existing DB and is a no-op when
the legacy dir is gone.