from __future__ import annotations

from pathlib import Path

import yaml

from aegis.config.schema import AegisConfig

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "aegis.example.yaml"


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

    raw_data = yaml.safe_load(resolved_path.read_text(encoding="utf-8")) or {}
    return AegisConfig.model_validate(raw_data), resolved_path
