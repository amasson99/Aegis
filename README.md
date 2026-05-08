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

Phase 0 intentionally stops at bootstrap behavior. Docker, firewall, SQLite, and alert integrations are not implemented yet. Use `--dry-run` to verify configuration and logging without side effects.
