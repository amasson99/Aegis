# Aegis Sentinel

Aegis Sentinel is a Windows-native Python daemon for monitoring Docker Desktop containers and applying deterministic defensive actions. This repository currently contains the Phase 0 bootstrap: package structure, configuration loading, structured logging, and a dry-run startup path.

## Requirements

- Windows 11 for the target runtime
- Python 3.12
- `uv` for Python and dependency management

## Quick Start

```powershell
uv python install 3.12
uv sync --all-groups
uv run python -m aegis --help
uv run python -m aegis --dry-run --config config/aegis.example.yaml
```

## Quality Gates

```powershell
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run pytest -m "not integration"
```

## Current Scope

Phase 1 now covers bootstrap behavior, immutable runtime contracts, grouped YAML configuration, and safe reload primitives. Docker, firewall, SQLite, and alert transport integrations are still not implemented. Use `--dry-run` to verify configuration and logging without side effects.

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
