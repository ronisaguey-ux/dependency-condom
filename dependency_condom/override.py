"""Explicit, one-shot edit overrides (no time window)."""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from . import paths


def _key(real_path: str, session_id: str = "") -> str:
    raw = (session_id or "*") + "\x00" + real_path
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def grant(real_path: str, *, session_id: str = "", reason: str = "") -> Path:
    paths.ensure_cache()
    path = paths.override_dir() / (_key(real_path, session_id) + ".json")
    record = {
        "path": real_path,
        "session_id": session_id or "",
        "reason": reason,
        "granted_at": time.time(),
        "one_shot": True,
    }
    path.write_text(json.dumps(record, indent=2) + "\n")
    return path


def has_override(real_path: str, *, session_id: str = "") -> bool:
    """Check a one-shot override for this session/path or a wildcard grant."""
    candidates = [_key(real_path, session_id)]
    if session_id:
        candidates.append(_key(real_path, ""))
    for key in candidates:
        p = paths.override_dir() / (key + ".json")
        if p.exists():
            return True
    return False


def consume_override(real_path: str, *, session_id: str = "") -> bool:
    candidates = [_key(real_path, session_id)]
    if session_id:
        candidates.append(_key(real_path, ""))
    for key in candidates:
        p = paths.override_dir() / (key + ".json")
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass
            return True
    return False
