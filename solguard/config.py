"""Local configuration and optional API-key management."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional


def config_path() -> Path:
    override = os.environ.get("SOLGUARD_CONFIG")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".solguard" / "config.json"


def load_config() -> dict:
    path = config_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_config(data: dict) -> None:
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def set_api_key(provider: str, api_key: str) -> None:
    data = load_config()
    data.setdefault("api_keys", {})[provider] = api_key
    save_config(data)


def get_api_key(provider: str) -> Optional[str]:
    env_name = f"SOLGUARD_{provider.upper().replace('-', '_')}_API_KEY"
    env_value = os.environ.get(env_name)
    if env_value:
        return env_value
    data = load_config()
    keys = data.get("api_keys", {})
    value = keys.get(provider) if isinstance(keys, dict) else None
    return value if isinstance(value, str) else None
