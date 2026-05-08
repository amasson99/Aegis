## Plan: Aegis Sentinel MVP

Build Aegis Sentinel as a foreground Python 3.12 daemon for Windows 11 that monitors Docker Desktop containers, normalizes logs and metrics into internal events, evaluates deterministic rules, and executes guarded responses. The recommended MVP narrows detection to machine-parseable structured logs first, keeps container shutdown implemented but disabled by default, uses SQLite as the authoritative local state store, and treats JSON incident snapshots as evidence artifacts rather than primary state.

**Steps**
1. Phase 0: Repository bootstrap. Create the Python package layout, dependency and tooling config, CLI entrypoint, default config template, logging bootstrap, and a dry-run execution path. This blocks all later work because every other module depends on stable runtime/config/logging contracts.
2. Phase 1: Runtime contracts and configuration. Define shared models for normalized events, incidents, bans, alert deliveries, and rule settings. Implement YAML config loading through pydantic validation, sensible defaults, environment/path resolution for Windows, and bounded hot reload that only applies safe scalar settings such as thresholds, cooldowns, and alert toggles. This depends on step 1.
3. Phase 2: Docker ingestion layer. Build a Docker client wrapper for the Windows named pipe, container discovery at startup, Docker lifecycle event subscription, per-container log tail management, and periodic resource polling. Normalize everything into a small set of internal event types with stable timestamps, container name/id, source stream, and parsed request/auth/resource payloads. This depends on step 2.
4. Phase 3: Parsing strategy for supported logs. Add parser adapters for machine-parseable container logs and explicitly reject unsupported free-form logs with warnings rather than guessing. The MVP parser contract should extract at minimum source IP, status code or auth outcome, user agent, request path, and timestamp when applicable. This depends on step 3 and is the prerequisite for meaningful HTTP/auth detectors.
5. Phase 4: Detection engine. Implement a detector interface plus shared sliding-window aggregation utilities, then add brute-force, request flood, suspicious user agent, and resource spike detectors. Add deduplication, per-IP cooldowns, per-rule rate limits, and severity mapping so repeated evidence does not create action storms. This depends on steps 2 and 4.
6. Phase 5: Response engine. Implement a firewall responder that creates tagged Windows Firewall rules, tracks expiry, and reconciles state on startup; implement the incident snapshot writer; and implement the container-stop responder behind an explicit opt-in config flag and severity guard. Firewall ban and snapshot handling depend on step 5. Container stop should only run after an incident reaches a configured severe level and should remain disabled by default.
7. Phase 6: Alerting and persistence. Implement SQLite-backed repositories for incidents, banned IPs, and alert history; add Discord webhook and SMTP alert transports with retries and failure logging; and wire alert fan-out from incident creation so response, persistence, and alerting stay decoupled. This depends on steps 5 and 6, but the transport implementations can be built in parallel with the storage layer once the incident schema is stable.
8. Phase 7: Orchestration and operator CLI. Build the main asyncio supervisor, graceful shutdown/restart behavior for monitor tasks, startup health checks for Docker connectivity and firewall/admin permissions, and CLI commands for start, dry-run, test-alert, and list-bans. This depends on steps 2 through 7.
9. Phase 8: Test harness and validation. Add unit tests for config validation, parser adapters, detector windows, cooldown/rate-limit logic, alert payload formatting, and ban expiry calculations. Add integration tests that run disposable containers, emit synthetic attack logs, verify incident creation, verify firewall rule creation/removal, and validate alert delivery with mocked transports. This can start in parallel with steps 4 through 7 once contracts stabilize, but full end-to-end validation depends on step 8.
10. Phase 9: Hardening and documentation. Add startup/install docs for Windows 11 and Docker Desktop, document the admin requirement for firewall actions, document the supported log formats, provide example configs, add retention/rotation policies for logs and snapshots, and run a 24-hour soak test before calling the MVP complete. This depends on all prior steps.

**Relevant files**
- c:\Users\amass\Documents\GitHub\aegis\prd.md — source requirements, scope boundaries, and acceptance criteria to trace through the implementation.
- c:\Users\amass\Documents\GitHub\aegis\pyproject.toml — packaging, dependency pins, pytest/ruff/mypy configuration, and CLI entrypoint declaration.
- c:\Users\amass\Documents\GitHub\aegis\aegis\main.py — foreground daemon entrypoint, argument parsing, and async supervisor bootstrap.
- c:\Users\amass\Documents\GitHub\aegis\aegis\config\schema.py — pydantic models for rules, actions, alert settings, retention, and Windows path settings.
- c:\Users\amass\Documents\GitHub\aegis\aegis\config\loader.py — YAML load/reload logic, validation fallback, and safe live-update rules.
- c:\Users\amass\Documents\GitHub\aegis\aegis\models\events.py — normalized event contracts emitted by monitors and consumed by detectors.
- c:\Users\amass\Documents\GitHub\aegis\aegis\models\incidents.py — incident severity, evidence, response action, and alert payload contracts.
- c:\Users\amass\Documents\GitHub\aegis\aegis\monitors\container.py — Docker Desktop lifecycle and log stream management.
- c:\Users\amass\Documents\GitHub\aegis\aegis\monitors\metrics.py — periodic container resource polling and threshold source data.
- c:\Users\amass\Documents\GitHub\aegis\aegis\parsers\base.py — parser interface for supported log formats.
- c:\Users\amass\Documents\GitHub\aegis\aegis\parsers\json_access.py — MVP parser for structured request/auth logs.
- c:\Users\amass\Documents\GitHub\aegis\aegis\detectors\base.py — shared detector interface and window helpers.
- c:\Users\amass\Documents\GitHub\aegis\aegis\detectors\bruteforce.py — repeated auth failure aggregation per IP/container.
- c:\Users\amass\Documents\GitHub\aegis\aegis\detectors\request_flood.py — request rate tracking per IP/container.
- c:\Users\amass\Documents\GitHub\aegis\aegis\detectors\user_agent.py — malicious/scanner signature matching.
- c:\Users\amass\Documents\GitHub\aegis\aegis\detectors\resource_spike.py — sustained CPU/memory spike detection.
- c:\Users\amass\Documents\GitHub\aegis\aegis\responders\firewall.py — Windows Firewall rule creation, lookup, and expiry cleanup.
- c:\Users\amass\Documents\GitHub\aegis\aegis\responders\container_stop.py — guarded container stop action.
- c:\Users\amass\Documents\GitHub\aegis\aegis\responders\snapshot.py — JSON incident evidence capture.
- c:\Users\amass\Documents\GitHub\aegis\aegis\alerts\discord.py — Discord webhook transport.
- c:\Users\amass\Documents\GitHub\aegis\aegis\alerts\smtp.py — SMTP transport.
- c:\Users\amass\Documents\GitHub\aegis\aegis\storage\db.py — SQLite schema and repositories for incidents, bans, and alert history.
- c:\Users\amass\Documents\GitHub\aegis\aegis\storage\logging.py — structlog and rotating file handler bootstrap.
- c:\Users\amass\Documents\GitHub\aegis\tests\unit\ — detector, parser, config, and repository tests.
- c:\Users\amass\Documents\GitHub\aegis\tests\integration\ — Docker/firewall/alert integration tests and fixtures.
- c:\Users\amass\Documents\GitHub\aegis\README.md — operator install, supported formats, and safety limitations.

**Verification**
1. Trace every PRD acceptance criterion in c:\Users\amass\Documents\GitHub\aegis\prd.md to at least one automated or manual verification task before implementation starts.
2. Run unit tests for config loading, detector thresholds, parser extraction, cooldown/rate-limit behavior, snapshot generation, and alert formatting on every change set.
3. Run Windows integration tests against Docker Desktop with disposable test containers that emit controlled attack patterns for brute-force, flood, suspicious user agent, and resource spike scenarios.
4. Verify firewall bans by checking that the tagged Windows Firewall rule exists after detection, blocks new traffic from the test IP, and is removed after expiry.
5. Verify that Discord and SMTP alerts succeed in normal mode and fail safely in degraded mode without interrupting monitoring.
6. Run daemon restart tests to confirm persisted bans and pending expiries reconcile correctly after an unclean shutdown.
7. Run a 24-hour soak test on Windows 11 with at least one normal service container and one noisy test container to validate stability, log rotation, and memory use.

**Decisions**
- In scope: Windows 11, Docker Desktop, single host, foreground daemon, rules-based detection, local storage, local alerts, dry-run support.
- Out of scope for MVP: Windows service implementation, Linux support, GUI, cloud sync, SIEM integration, AI/LLM detection, deep packet inspection, enterprise fleet management.
- Detection scope is intentionally narrow at first: only logs that can be mapped reliably into structured request/auth events should drive automated responses. Unsupported logs should be observable but non-actionable until parser support exists.
- Container shutdown should be shipped but remain disabled by default, require explicit config opt-in, and be protected by severity and cooldown logic so bans/alerts remain the default response.
- SQLite should be the system of record for incidents, bans, and alert history. JSON files should store incident snapshots and exported evidence only.
- Startup should fail fast or downgrade cleanly when required capabilities are missing: no Docker access means no monitoring; no admin/firewall privileges means alert-and-log only if configured rather than silent partial behavior.

**Further Considerations**
1. If you want broader compatibility with arbitrary self-hosted apps, the first post-MVP investment should be parser profiles for common plaintext formats such as nginx, Caddy, Traefik, and app-specific auth logs.
2. If you later need unattended operation, the cleanest follow-on is Task Scheduler or NSSM packaging around the existing foreground daemon rather than introducing a native Windows service immediately.
3. A small attack-simulation utility or fixture suite will pay off early because the hardest part of this product is validating detector behavior without creating false confidence from synthetic-only inputs.

**Phase 0 Implementation Notes For Future Agents**
- Phase 0 is implemented with a `src` layout under `src/aegis/`. Do not move modules back to the repository root; extend the package in place.
- Package and environment management are standardized on `uv`. Use `uv sync --all-groups`, commit `uv.lock`, and keep the project pinned to Python 3.12 unless there is an explicit decision to widen support.
- The authoritative bootstrap modules are `src/aegis/cli.py`, `src/aegis/main.py`, `src/aegis/config/schema.py`, `src/aegis/config/loader.py`, and `src/aegis/storage/logging.py`. Future phases should extend these files instead of introducing duplicate bootstrap or config paths.
- The checked-in operator config template is `config/aegis.example.yaml`. Runtime state is expected to live under `%LOCALAPPDATA%\AegisSentinel` on Windows or the fallback local data directory on non-Windows hosts used for development and CI.
- Structured logging is already wired through `structlog` with a rotating file handler. Preserve JSON logs and keep later event and incident records serializable without custom side channels.
- `--dry-run` is the only implemented runtime path in Phase 0. Later phases should preserve dry-run safety by keeping Docker, firewall, database, and alert side effects behind explicit execution boundaries.
- Quality gates are standardized on `ruff`, `mypy`, `pytest`, `pre-commit`, and GitHub Actions. Avoid layering redundant tools unless there is a concrete gap that this stack cannot cover.
- Placeholder packages already exist for `alerts`, `detectors`, `models`, `monitors`, `responders`, `storage`, and `utils`. Add new phase-specific modules inside those packages rather than inventing parallel top-level directories.
- When Phase 1 begins, expand the existing config schema rather than replacing it. When Phase 7 lands, add new CLI commands in `src/aegis/cli.py` and keep `python -m aegis` and the `aegis` script behavior aligned.
- Validation baseline for any follow-on work: `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `uv run pytest -m "not integration"`, and `uv run python -m aegis --dry-run --config config/aegis.example.yaml`.

**Phase 1 Implementation Notes For Future Agents**
- Phase 1 is implemented in place on top of the Phase 0 bootstrap. The authoritative files are `src/aegis/config/schema.py`, `src/aegis/config/loader.py`, `src/aegis/models/common.py`, `src/aegis/models/events.py`, and `src/aegis/models/incidents.py`.
- The public YAML shape is now grouped under `detectors`, `responders`, `alerts`, and `retention`. Preserve that grouped schema in `config/aegis.example.yaml` instead of reintroducing flat top-level detector blocks.
- `paths.state_dir` remains optional. When operators set it in YAML, relative values are resolved against the config file directory in `src/aegis/config/loader.py`; do not assume the current working directory.
- Safe reload support stops at loader primitives for now. `ConfigReloadManager` compares normalized configs, fingerprints the file, and only applies pre-approved scalar changes such as thresholds, cooldowns, severities, durations, enable flags, and retention day counts.
- Structural config edits are intentionally rejected and should still require a restart. That includes `paths`, `logging`, responder naming, Discord webhook destinations, SMTP connection details, and `detectors.suspicious_user_agent.signatures`.
- Core domain contracts now exist for normalized events and incidents. `NormalizedEvent` covers request/auth/resource payloads with timezone-aware timestamps, and `Incident` carries severity, evidence, and action summaries. Persistence-specific ban state and alert delivery state are still deferred to later phases.
- `src/aegis/main.py` still only implements the dry-run execution path, but its log messaging now reflects the Phase 1 state. Keep future side effects behind explicit dry-run boundaries.
- Unit coverage for Phase 1 lives primarily in `tests/unit/test_config_loader.py` and `tests/unit/test_models.py`. Extend those tests when changing the reload boundary, event payload requirements, or incident/action timestamp rules.
- Validated Phase 1 command set: `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src tests`, `uv run pytest -m "not integration and not windows and not requires_docker"`, and `uv run python -m aegis --dry-run --config config/aegis.example.yaml`.