# Contributing

## Development Setup

```powershell
uv python install 3.12
uv sync --all-groups
```

## Before Opening a PR

Run the local quality gates:

```powershell
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run pytest -m "not integration"
```

Use `uv run python -m aegis --dry-run --config config/aegis.example.yaml` to validate the bootstrap runtime path.
