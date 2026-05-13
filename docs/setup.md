# Windows Setup

Aegis Sentinel targets a single Windows 11 host running Docker Desktop and Python 3.12.

## Prerequisites

- Windows 11 with Docker Desktop installed and running.
- Docker Desktop configured for Linux containers.
- Python 3.12.
- `uv` for environment and dependency management.
- An elevated PowerShell session if you want the firewall responder to create or remove Windows Firewall rules.

## Install

```powershell
uv python install 3.12
uv sync --all-groups
uv run python -m aegis --help
```

The default runtime state directory is `%LOCALAPPDATA%\AegisSentinel`.
Aegis stores its SQLite database, rotating logs, and incident snapshots under that directory unless `paths.state_dir` is overridden in YAML.

## First-run flow

1. Review `config/aegis.example.yaml` and set parser routes for the container names you actually want to monitor.
2. Start with `responders.firewall.enabled: false` and `responders.container_stop.enabled: false` until you have validated detections in dry-run or snapshot-only mode.
3. Run a dry-run startup check.

```powershell
uv run python -m aegis start --dry-run --config config/aegis.example.yaml
```

4. When you are ready for live enforcement, launch Aegis from an elevated PowerShell session if the firewall responder is enabled.

```powershell
uv run python -m aegis start --config config/aegis.example.yaml
```

## Docker Desktop notes

- If Aegis cannot connect to Docker Desktop, check that Docker Desktop is running and that the Docker API is reachable from the current shell.
- The default Windows Docker endpoint is the named pipe `npipe:////./pipe/docker_engine`.
- If you need a custom endpoint, set `monitors.docker.endpoint` explicitly in YAML.

## Validation commands

```powershell
uv run python -m aegis start --dry-run --config config/aegis.example.yaml
uv run python -m aegis test-alert --config config/aegis.example.yaml
uv run python -m aegis list-bans --config config/aegis.example.yaml
```
