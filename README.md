# Aegis Sentinel

Aegis Sentinel is a Windows-native Python daemon for monitoring Docker Desktop containers and applying deterministic defensive actions. This repository now includes the Phase 3 foundation: grouped configuration, structured logging, Docker Desktop ingestion, and a strict parser layer for explicitly routed structured JSON container logs.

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

The current implementation covers bootstrap behavior, immutable runtime contracts, grouped YAML configuration, safe reload primitives, Docker Desktop ingestion, and structured JSON log parsing for explicitly configured containers. Detection, persistence, firewall responses, and alert transports are still ahead. Use `--dry-run` to verify configuration and logging without side effects.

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
