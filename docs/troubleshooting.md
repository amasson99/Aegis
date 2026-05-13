# Troubleshooting

## Docker connectivity fails at startup

Symptoms:

- `Unable to connect to Docker Desktop` in the log.
- Runtime exits during startup.

Checks:

- Confirm Docker Desktop is running.
- Run `docker version` from the same PowerShell session.
- If you rely on a non-default endpoint, set `monitors.docker.endpoint` explicitly.

## Firewall responder is unavailable

Symptoms:

- Startup logs `responder.startup_unavailable` for the firewall responder.
- Incidents record a skipped firewall action with a startup capability message.

Checks:

- Start Aegis from an elevated PowerShell session.
- Confirm local policy allows `Get-NetFirewallRule`, `New-NetFirewallRule`, and `Remove-NetFirewallRule`.
- Keep `responders.firewall.enabled: false` until host permissions are confirmed.

## No incidents from container logs

Symptoms:

- Raw log events appear, but no detectors fire.

Checks:

- Confirm the container name is listed under `parsers.routes`.
- Confirm the container emits one JSON object per line.
- Verify required fields exist for the parser shape you expect.
- Remember that unsupported logs are intentionally non-actionable.

## Alerts never send

Symptoms:

- `aegis test-alert` prints `No enabled alert transports are configured.`
- Alert deliveries stay empty in SQLite.

Checks:

- Enable at least one alert transport in YAML.
- For Discord, set `alerts.discord.webhook_url`.
- For SMTP, set `host`, `from_address`, and at least one recipient.
- If SMTP authentication is required, make sure the password environment variable exists in the current shell.

## State directory grows unexpectedly

Checks:

- Review `retention.*` values and log rotation settings.
- Keep the runtime active long enough for hourly retention cleanup to run.
- Inspect the snapshot directory for old evidence files that were created before retention settings were lowered.
