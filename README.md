# Aegis Sentinel

Aegis Sentinel is a Windows-native Python daemon for monitoring Docker Desktop containers, turning supported logs and metrics into normalized events, applying deterministic detectors, and executing guarded responses with local persistence and alerting.

## Requirements

- Windows 11 for the target runtime
- Docker Desktop with Linux containers enabled
- Python 3.12
- `uv` for Python and dependency management

If you enable the Windows Firewall responder, start Aegis from an elevated PowerShell session.

## Quick Start

```powershell
uv python install 3.12
uv sync --all-groups
uv run python -m aegis --help
uv run python -m aegis start --dry-run --config config/aegis.example.yaml
```

Recommended rollout order:

1. Review `config/aegis.example.yaml` and add parser routes for the exact container names you want to monitor.
2. Start with snapshot-only or dry-run validation before enabling firewall enforcement.
3. Use `uv run python -m aegis test-alert --config config/aegis.example.yaml` to validate alert transport wiring.
4. Use `uv run python -m aegis list-bans --config config/aegis.example.yaml` to inspect persisted ban state.

## Quality Gates

```powershell
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
uv run pytest -m "not integration and not windows and not requires_docker"
uv run pytest tests/integration/test_pipeline.py --no-cov -m "integration and requires_docker"
```

## Current Scope

The current implementation includes:

- grouped YAML configuration with safe reload boundaries
- Docker Desktop log, lifecycle, and resource ingestion
- structured JSON parsing for explicitly routed containers
- brute-force, request-flood, suspicious-user-agent, and resource-spike detectors
- snapshot, firewall, and guarded container-stop responders
- SQLite-backed incident, ban, and alert-delivery persistence
- Discord and SMTP alert transports
- startup reconciliation, operator CLI commands, and retention maintenance for database history and snapshots

Use `--dry-run` to verify configuration and logging without Docker, firewall, database, snapshot, or alert side effects.

## Safety Notes

- The parser surface is intentionally narrow. Unsupported logs remain observable but non-actionable.
- `responders.container_stop.enabled` ships disabled by default and should stay that way until you have validated incident quality on the target host.
- Firewall actions depend on Windows administrative privileges and local firewall policy.
- The repository does not currently provide Windows service packaging or plaintext web-server parser profiles.

## Operator Docs

- `docs/setup.md`
- `docs/log-formats.md`
- `docs/hardening.md`
- `docs/retention-cleanup.md`
- `docs/troubleshooting.md`
- `docs/soak-test.md`

## Phase 1 Configuration

The config schema now groups operator settings under `detectors`, `responders`, `alerts`, and `retention` while preserving the existing `paths`, `logging`, and `runtime` sections.

Key defaults:

- `detectors.bruteforce.threshold`: `25` within `60` seconds
- `detectors.request_flood.threshold`: `300` within `60` seconds
- `detectors.resource_spike.cpu_threshold_percent`: `90.0`
- `responders.firewall.default_ban_seconds`: `3600`
- `responders.container_stop.enabled`: `false`

`paths.state_dir` is optional. When provided as a relative path, Aegis resolves it relative to the YAML config file location rather than the current working directory.

## Hot Reload Boundary

Phase 1 implements reload primitives in the config loader, not a long-running watcher. Safe reloads are limited to scalar detector thresholds, cooldowns, severities, responder toggles/durations, alert enablement flags, and retention day counts. Structural changes such as path settings, logging settings, alert destinations, or suspicious user-agent signature lists are rejected and require a restart.

## Phase 3 Parsing

Phase 3 introduces an explicit parser stage between raw Docker log normalization and later detector work. The MVP parser support is intentionally narrow:

- A container must be explicitly routed under `parsers.routes` before Aegis attempts to parse its log lines.
- The built-in `json_access` parser only accepts structured JSON object payloads.
- Request logs must provide `client_ip`, `path`, `status_code`, and `user_agent` to become `http_request` events.
- Auth logs must provide `client_ip` and `outcome` to become `auth_attempt` events.
- Unmatched logs remain observable as raw `log` events. Rejected logs for configured parser routes emit rate-limited warnings rather than guessed partial parses.

Example route:

```yaml
parsers:
  routes:
    - parser: json_access
      container_names:
        - example-web
      source_streams:
        - stdout
```
