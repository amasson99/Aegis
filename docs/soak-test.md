# 24-Hour Soak Test

This runbook validates that Aegis remains stable on a Windows 11 host over a full day of normal and noisy container activity.

## Goal

Verify:

- Docker connectivity remains stable.
- Detector state does not grow without bound.
- Log rotation works.
- Retention maintenance executes on startup and hourly.
- Snapshot growth stays within the configured retention window.
- Alerts and persisted bans continue to reconcile after restart.

## Prerequisites

- Windows 11 host with Docker Desktop.
- Python 3.12 environment prepared with `uv sync --all-groups`.
- A config file that routes the test container names through `parsers.routes`.
- An elevated PowerShell session if firewall response validation is part of the soak.

## Suggested containers

Use one mostly quiet container and one noisy container that emits structured JSON logs.

Example noisy container:

```powershell
docker run -d --name aegis-soak-noisy busybox:1.36.1 sh -c "while true; do echo '{\"client_ip\":\"198.51.100.40\",\"method\":\"GET\",\"path\":\"/login\",\"status_code\":401,\"user_agent\":\"sqlmap/1.8\"}'; sleep 10; done"
```

## Procedure

1. Start with a dry-run and confirm the config loads.
2. Start the live runtime with the soak config.
3. Record the initial size of the state directory.
4. Let the runtime run for 24 hours.
5. Restart Aegis once during the window to verify persisted state and ban reconciliation.
6. If firewall actions are enabled, confirm that Aegis-managed rules still match active bans after restart.

## Observe during the run

- Rotating log files under the log directory.
- Snapshot creation rate under the snapshot directory.
- SQLite database growth.
- Alert delivery records for expected incidents.
- CPU and memory use of the Python process.

## Pass criteria

- No unhandled runtime crash.
- Docker monitor reconnects or remains healthy throughout the run.
- Log rotation remains bounded by the configured file count and size.
- Retention cleanup removes expired snapshots and old database history.
- Restart does not orphan active bans or duplicate alert storms.
