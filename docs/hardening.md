# Hardening Checklist

Aegis is designed to be cautious by default, but operators still need to stage enforcement deliberately.

## Recommended rollout order

1. Start with `aegis start --dry-run` to verify configuration and logging.
2. Enable parser routes only for containers that emit supported structured JSON logs.
3. Keep `responders.snapshot.enabled: true` so incidents retain evidence.
4. Leave `responders.firewall.enabled: false` until you have reviewed real detections on the target host.
5. Keep `responders.container_stop.enabled: false` unless you explicitly want high-severity automatic container shutdown.

## Host hardening

- Run Aegis on a host dedicated to Docker Desktop monitoring rather than a shared workstation if possible.
- Treat Docker API access as privileged. Anyone who can control the Docker socket can influence what Aegis sees and does.
- Use a dedicated elevated PowerShell session for live firewall actions instead of running every shell as administrator.
- Keep the state directory under an operator-controlled path if `%LOCALAPPDATA%` is redirected or shared.

## Config hardening

- Prefer `monitors.docker.include_names` or label filters over broad host-wide monitoring.
- Keep alert destinations minimal and use environment variables for SMTP passwords.
- Review `responders.firewall.rule_prefix` before production rollout so Aegis-managed rules are easy to identify and clean up.
- Keep detector thresholds conservative until you have baseline traffic samples from the monitored containers.

## What Aegis does not do

- It does not inspect packets or perform deep network analysis.
- It does not parse arbitrary plaintext web server logs in the MVP.
- It does not synchronize incidents or bans to a remote control plane.
- It does not run as a Windows service in this repository state.
