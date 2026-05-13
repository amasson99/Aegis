# Integration Tests

The integration suite is split by host capability so contributors can run the highest-fidelity checks their environment supports.

## Docker-backed pipeline tests

These tests require Docker Desktop and validate the parser, detector, responder, persistence, and alert pipeline with disposable containers that emit structured JSON logs.

```powershell
uv run pytest tests/integration/test_pipeline.py --no-cov -m "integration and requires_docker"
```

## Windows firewall tests

These tests require a Windows host and an elevated shell. They exercise the live PowerShell firewall adapter and clean up any tagged rules during teardown.

```powershell
uv run pytest tests/integration/test_firewall.py --no-cov -m "integration and windows"
```

## Notes

- The Docker-backed tests pull `busybox:1.36.1` on demand if it is not already cached locally.
- The firewall suite is intended for local validation only; it is not part of GitHub-hosted CI.
- Both suites write state under pytest temporary directories and leave the default `%LOCALAPPDATA%\AegisSentinel` runtime path untouched.
