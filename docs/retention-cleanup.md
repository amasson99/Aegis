# Retention And Cleanup

Aegis keeps SQLite as the authoritative state store and writes JSON snapshots as evidence artifacts.
Retention is enforced automatically during runtime startup and then once per hour while the monitor runtime remains active.

## What gets pruned

- Incident rows older than `retention.incident_log_days`.
- Inactive ban history older than `retention.ban_history_days`.
- Alert delivery history older than `retention.alert_history_days`.
- Snapshot JSON files older than `retention.incident_snapshot_days`.

Active firewall bans are not deleted by retention cleanup.
Rotating application logs are handled separately by the logging configuration.

## Default settings

```yaml
retention:
  incident_snapshot_days: 7
  incident_log_days: 14
  alert_history_days: 30
  ban_history_days: 30
```

## Log rotation

The default file logger uses a rotating handler:

```yaml
logging:
  file_name: aegis.log
  max_bytes: 5242880
  backup_count: 5
```

This keeps the active log plus five rotated files of roughly 5 MB each.

## Operational guidance

- Keep Aegis running long enough for startup and hourly maintenance to execute.
- If the daemon is stopped for an extended period, retention cleanup is deferred until the next startup.
- Review incident snapshots before shortening `incident_snapshot_days`, because deleted snapshots are not recoverable from SQLite.
- If you need to reclaim disk immediately, stop the daemon first, back up the state directory, and then remove old snapshot files manually.
