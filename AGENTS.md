# Aegis Integration Guide

Use this file when you are integrating an application with Aegis Sentinel.
Aegis only takes automated action on Docker containers that are explicitly routed to a supported parser and emit structured JSON logs that match the supported event shapes.
If the application cannot emit the log formats below, do not claim full Aegis integration.

## Log Contract

- Emit one JSON object per log line.
- Prefer writing actionable logs to `stdout` unless you intentionally route `stderr`.
- Keep container names stable. Aegis routes by container name.
- Use canonical field names shown here even though the parser accepts some aliases.
- Prefer ISO 8601 timestamps when you include `timestamp`.

### HTTP request logs

Use this shape for request traffic that should drive request-flood, brute-force, or suspicious-user-agent detection.

Required fields:

- `client_ip`
- `path`
- `status_code` as an integer from `100` to `599`
- `user_agent`

Optional fields:

- `method`
- `timestamp`

Example:

```json
{"client_ip":"198.51.100.20","method":"POST","path":"/login","status_code":401,"user_agent":"Mozilla/5.0","timestamp":"2026-05-13T18:22:41Z"}
```

### Authentication logs

Use this shape for login or credential-check outcomes that should drive brute-force detection.

Required fields:

- `client_ip`
- `outcome`

Optional fields:

- `username`
- `reason`
- `timestamp`

Preferred `outcome` values are `success` and `failed`.
Booleans are also accepted, but canonical string values are easier to read and review.

Example:

```json
{"client_ip":"203.0.113.10","username":"admin","outcome":"failed","reason":"bad password","timestamp":"2026-05-13T18:22:44Z"}
```

## Unsupported Inputs

- Plaintext nginx, Caddy, Traefik, or arbitrary free-form application logs are not parsed into actionable events.
- Multiline JSON, JSON arrays, and non-object JSON payloads are not supported.
- Logs from containers not listed in `parsers.routes` remain observable but non-actionable.

If the application needs a different actionable log shape, add a new explicit parser profile instead of relying on heuristic extraction.

## Wire The Application Into Aegis

1. Start from [config/aegis.example.yaml](config/aegis.example.yaml).
2. Add a parser route for the exact container name that emits actionable logs.
3. Route the normal stream for those logs, usually `stdout`.
4. For first rollout, keep destructive responders disabled until detections are validated.
5. Run Aegis in dry-run mode before any live enforcement.

Example route:

```yaml
parsers:
  routes:
    - parser: json_access
      container_names:
        - my-app
      source_streams:
        - stdout
```

If the application emits actionable logs from more than one container, add a route for each container you want Aegis to parse.

## Setup And Validation Workflow

Environment requirements:

- Windows 11 host
- Docker Desktop with Linux containers enabled
- Python 3.12
- `uv` for environment and dependency management

Recommended workflow:

1. Install dependencies.
2. Create or update an Aegis config derived from [config/aegis.example.yaml](config/aegis.example.yaml).
3. Add the application's parser route.
4. Set `responders.firewall.enabled: false` for the first live validation pass.
5. Leave `responders.container_stop.enabled: false` until incident quality is proven.
6. Run dry-run startup validation.
7. Optionally validate alert delivery.
8. Start live monitoring when the dry-run output looks correct.

Commands:

```powershell
uv python install 3.12
uv sync --all-groups
uv run python -m aegis start --dry-run --config config/aegis.example.yaml
uv run python -m aegis test-alert --config config/aegis.example.yaml
uv run python -m aegis start --config config/aegis.example.yaml
```

Run the live start command from an elevated PowerShell session only when firewall response is enabled.

## Do / Don't

Do:

- emit one JSON object per line
- use canonical field names
- include `client_ip` on request and auth events
- keep container names stable and route them explicitly
- validate with `start --dry-run` before live monitoring
- start with snapshot-only or alert-only validation before enforcement

Don't:

- assume Aegis parses plaintext access logs
- omit required fields and still expect automated action
- rename containers without updating `parsers.routes`
- enable firewall or container-stop as the first rollout step
- describe unsupported log formats as integrated

## Source Of Truth

- [README.md](README.md)
- [docs/log-formats.md](docs/log-formats.md)
- [docs/setup.md](docs/setup.md)
- [config/aegis.example.yaml](config/aegis.example.yaml)
- [src/aegis/config/schema.py](src/aegis/config/schema.py)