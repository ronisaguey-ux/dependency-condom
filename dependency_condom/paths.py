"""Filesystem locations for dependency-condom."""
from __future__ import annotations

import os
from pathlib import Path


def _expand(value: str, default: str) -> Path:
    raw = os.environ.get(value) or default
    return Path(raw).expanduser()


def hub_dir() -> Path:
    return _expand("DC_HUB", "~/config-hub")


def cache_dir() -> Path:
    return _expand("DC_HOME", "~/.cache/dependency-condom")


def graph_path() -> Path:
    return cache_dir() / "ast-graph.json"


def state_dir() -> Path:
    return cache_dir() / "state"


def override_dir() -> Path:
    return cache_dir() / "overrides"


def backup_dir() -> Path:
    return cache_dir() / "backups"


def log_path() -> Path:
    return cache_dir() / "error.log"


def ensure_cache() -> None:
    for d in (cache_dir(), state_dir(), override_dir(), backup_dir()):
        d.mkdir(parents=True, exist_ok=True)


def manifest_path(hub: Path | None = None) -> Path:
    return (hub or hub_dir()) / "manifest.json"
