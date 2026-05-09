from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import ValidationError

from aegis.config.schema import AegisConfig

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "aegis.example.yaml"
SCALAR_VALUE_TYPES = (str, int, float, bool, type(None))
SAFE_RELOAD_PATHS = {
    ("parsers", "enabled"),
    ("parsers", "unsupported_log_warning_cooldown_seconds"),
    ("parsers", "json_access", "enabled"),
    ("detectors", "bruteforce", "enabled"),
    ("detectors", "bruteforce", "threshold"),
    ("detectors", "bruteforce", "interval_seconds"),
    ("detectors", "bruteforce", "cooldown_seconds"),
    ("detectors", "bruteforce", "severity"),
    ("detectors", "request_flood", "enabled"),
    ("detectors", "request_flood", "threshold"),
    ("detectors", "request_flood", "interval_seconds"),
    ("detectors", "request_flood", "cooldown_seconds"),
    ("detectors", "request_flood", "severity"),
    ("detectors", "suspicious_user_agent", "enabled"),
    ("detectors", "suspicious_user_agent", "cooldown_seconds"),
    ("detectors", "suspicious_user_agent", "severity"),
    ("detectors", "resource_spike", "enabled"),
    ("detectors", "resource_spike", "cpu_threshold_percent"),
    ("detectors", "resource_spike", "memory_threshold_percent"),
    ("detectors", "resource_spike", "sustained_seconds"),
    ("detectors", "resource_spike", "cooldown_seconds"),
    ("detectors", "resource_spike", "severity"),
    ("responders", "firewall", "enabled"),
    ("responders", "firewall", "default_ban_seconds"),
    ("responders", "firewall", "cooldown_seconds"),
    ("responders", "firewall", "minimum_severity"),
    ("responders", "snapshot", "enabled"),
    ("responders", "snapshot", "recent_log_lines"),
    ("responders", "snapshot", "include_container_metadata"),
    ("responders", "container_stop", "enabled"),
    ("responders", "container_stop", "cooldown_seconds"),
    ("responders", "container_stop", "minimum_severity"),
    ("alerts", "discord", "enabled"),
    ("alerts", "discord", "cooldown_seconds"),
    ("alerts", "smtp", "enabled"),
    ("alerts", "smtp", "cooldown_seconds"),
    ("retention", "incident_snapshot_days"),
    ("retention", "incident_log_days"),
    ("retention", "alert_history_days"),
    ("retention", "ban_history_days"),
}
MISSING = object()


@dataclass(frozen=True, slots=True)
class ConfigChange:
    path: tuple[str, ...]
    old_value: object
    new_value: object

    @property
    def dotted_path(self) -> str:
        return ".".join(self.path)


@dataclass(frozen=True, slots=True)
class ReloadDecision:
    status: str
    config: AegisConfig
    accepted_changes: tuple[ConfigChange, ...] = ()
    rejected_changes: tuple[ConfigChange, ...] = ()
    reason: str | None = None


def _fingerprint_config(config_path: Path) -> str | None:
    if not config_path.exists():
        return None

    return hashlib.sha256(config_path.read_bytes()).hexdigest()


def _normalize_raw_config(raw_data: object, config_path: Path) -> dict[str, object]:
    if raw_data is None:
        return {}
    if not isinstance(raw_data, dict):
        raise ValueError("Configuration root must be a YAML mapping")

    normalized = dict(raw_data)
    paths_section = normalized.get("paths")
    if isinstance(paths_section, dict):
        normalized_paths = dict(paths_section)
        state_dir = normalized_paths.get("state_dir")
        if isinstance(state_dir, str):
            expanded_path = Path(os.path.expanduser(os.path.expandvars(state_dir)))
            if not expanded_path.is_absolute():
                normalized_paths["state_dir"] = str((config_path.parent / expanded_path).resolve())
            else:
                normalized_paths["state_dir"] = str(expanded_path)
        normalized["paths"] = normalized_paths

    return normalized


def _load_config_from_path(config_path: Path) -> AegisConfig:
    raw_data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    normalized_data = _normalize_raw_config(raw_data, config_path)
    return AegisConfig.model_validate(normalized_data)


def _diff_values(
    old_value: object,
    new_value: object,
    path: tuple[str, ...] = (),
) -> list[ConfigChange]:
    if isinstance(old_value, dict) and isinstance(new_value, dict):
        changes: list[ConfigChange] = []
        keys = set(old_value) | set(new_value)
        for key in sorted(keys):
            nested_old = old_value.get(key, MISSING)
            nested_new = new_value.get(key, MISSING)
            changes.extend(_diff_values(nested_old, nested_new, (*path, str(key))))
        return changes

    if old_value != new_value:
        return [ConfigChange(path=path, old_value=old_value, new_value=new_value)]
    return []


def diff_configs(current: AegisConfig, candidate: AegisConfig) -> tuple[ConfigChange, ...]:
    current_data = current.model_dump(mode="python")
    candidate_data = candidate.model_dump(mode="python")
    return tuple(_diff_values(current_data, candidate_data))


def is_safe_reload_change(change: ConfigChange) -> bool:
    return (
        change.path in SAFE_RELOAD_PATHS
        and isinstance(change.old_value, SCALAR_VALUE_TYPES)
        and isinstance(change.new_value, SCALAR_VALUE_TYPES)
    )


def resolve_config_path(config_path: Path | None) -> Path | None:
    if config_path is not None:
        return config_path.expanduser().resolve()

    if DEFAULT_CONFIG_PATH.exists():
        return DEFAULT_CONFIG_PATH

    return None


def load_config(config_path: Path | None = None) -> tuple[AegisConfig, Path | None]:
    resolved_path = resolve_config_path(config_path)
    if resolved_path is None:
        return AegisConfig(), None

    return _load_config_from_path(resolved_path), resolved_path


class ConfigReloadManager:
    def __init__(self, config: AegisConfig, config_path: Path | None) -> None:
        self._config = config
        self._config_path = config_path
        self._observed_fingerprint = (
            _fingerprint_config(config_path) if config_path is not None else None
        )

    @property
    def config(self) -> AegisConfig:
        return self._config

    @property
    def config_path(self) -> Path | None:
        return self._config_path

    def has_path_changed(self) -> bool:
        if self._config_path is None:
            return False

        return _fingerprint_config(self._config_path) != self._observed_fingerprint

    def reload(self) -> ReloadDecision:
        if self._config_path is None:
            return ReloadDecision(
                status="unchanged",
                config=self._config,
                reason="No configuration file path is set.",
            )

        fingerprint = _fingerprint_config(self._config_path)
        if fingerprint == self._observed_fingerprint:
            return ReloadDecision(
                status="unchanged",
                config=self._config,
                reason="Configuration file has not changed.",
            )

        if fingerprint is None:
            self._observed_fingerprint = fingerprint
            return ReloadDecision(
                status="rejected",
                config=self._config,
                reason="Configuration file is missing.",
            )

        try:
            candidate = _load_config_from_path(self._config_path)
        except (FileNotFoundError, OSError, ValidationError, ValueError, yaml.YAMLError) as exc:
            self._observed_fingerprint = fingerprint
            return ReloadDecision(
                status="rejected",
                config=self._config,
                reason=f"Configuration reload failed: {exc}",
            )

        self._observed_fingerprint = fingerprint
        changes = diff_configs(self._config, candidate)
        if not changes:
            return ReloadDecision(
                status="unchanged",
                config=self._config,
                reason="Configuration content is unchanged after normalization.",
            )

        accepted_changes = tuple(change for change in changes if is_safe_reload_change(change))
        rejected_changes = tuple(change for change in changes if not is_safe_reload_change(change))
        if rejected_changes:
            return ReloadDecision(
                status="rejected",
                config=self._config,
                accepted_changes=accepted_changes,
                rejected_changes=rejected_changes,
                reason="Configuration contains changes outside the safe reload boundary.",
            )

        self._config = candidate
        return ReloadDecision(
            status="applied",
            config=self._config,
            accepted_changes=accepted_changes,
        )
