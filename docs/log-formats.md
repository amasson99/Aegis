# Supported Log Formats

Aegis only takes automated action on logs that are explicitly routed to a supported parser. Everything else remains observable but non-actionable.

## Parser routing

A container must be listed under `parsers.routes` before Aegis attempts structured parsing.
The MVP parser set is intentionally narrow and favors deterministic extraction over best-effort guessing.

```yaml
parsers:
  routes:
    - parser: json_access
      container_names:
        - example-web
      source_streams:
        - stdout
```

## `json_access` parser

The built-in `json_access` parser accepts a single JSON object per log line.
If the payload does not match one of the supported shapes below, Aegis leaves the line as a raw log event and emits a rate-limited warning.

### HTTP request shape

Required fields:

- `client_ip`
- `path`
- `status_code`
- `user_agent`

Optional fields:

- `method`
- `timestamp`

Example:

```json
{"client_ip":"198.51.100.20","method":"GET","path":"/login","status_code":401,"user_agent":"curl/8.7.1"}
```

This becomes an internal `http_request` event and can drive the request-flood, brute-force, and suspicious-user-agent detectors.

### Authentication shape

Required fields:

- `client_ip`
- `outcome`

Optional fields:

- `username`
- `reason`
- `timestamp`

Example:

```json
{"client_ip":"203.0.113.10","username":"admin","outcome":"failed","reason":"bad password"}
```

This becomes an internal `auth_attempt` event and can drive the brute-force detector.

## Timestamp behavior

- If a JSON payload includes its own timestamp, the parser uses it when valid.
- If the payload omits a timestamp, Aegis falls back to the Docker log timestamp prefix when available.
- If neither timestamp source is valid, Aegis uses the local ingest time.

## Unsupported formats

The current MVP does not attempt free-form parsing for nginx, Caddy, Traefik, or arbitrary application logs.
If you need automated action for those formats, add a new explicit parser profile rather than relying on heuristic extraction.
