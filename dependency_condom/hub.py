"""Config hub: symlink manifest and guarded-target resolution."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from . import paths


def hub_dir() -> Path:
    return paths.hub_dir()


def walk_hub(hub: Path | None = None) -> list[dict]:
    """Every entry under the hub: symlinks resolve to their real target.

    Returns a list of dicts:
      {"entry": "relative/path/in/hub", "kind": "symlink|file|dir",
       "target": "<real absolute path>", "link": "<path of the entry>"}
    Directories that are symlinks are recorded once and not descended into;
    real directories are descended so their files are guarded too.
    """
    hub = hub or hub_dir()
    out: list[dict] = []
    if not hub.exists():
        return out
    for root, dirs, files in os.walk(hub):
        # do not descend into hidden git metadata
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in list(dirs) + files:
            if name == "manifest.json" and Path(root) == hub:
                continue
            p = Path(root) / name
            rel = str(p.relative_to(hub))
            if p.is_symlink():
                try:
                    target = os.path.realpath(p)
                except OSError:
                    target = ""
                out.append({"entry": rel, "kind": "symlink", "link": str(p), "target": target})
                if name in dirs:
                    dirs.remove(name)
            elif p.is_dir():
                continue
            elif p.is_file():
                out.append({"entry": rel, "kind": "file", "link": str(p), "target": os.path.realpath(p)})
    return out


def guarded_paths(hub: Path | None = None) -> dict[str, dict]:
    """Map real absolute target path -> manifest entry record."""
    result: dict[str, dict] = {}
    for item in walk_hub(hub):
        target = item.get("target")
        if target:
            result[target] = item
    return result


def is_guarded(path: str | Path, hub: Path | None = None) -> dict | None:
    """Return the manifest record when *path* is a guarded hub target or inside one."""
    hub = hub or hub_dir()
    # Resolve the path through the hub symlink aliases as well: if the caller
    # writes to the symlink path, realpath maps it to the same target.
    try:
        real = os.path.realpath(str(path))
    except OSError:
        real = str(path)
    guarded = guarded_paths(hub)
    if real in guarded:
        return guarded[real]
    # a path inside a guarded directory target
    for target, record in guarded.items():
        try:
            if os.path.isdir(target) and (real == target or real.startswith(target.rstrip("/") + "/")):
                return record
        except OSError:
            continue
    return None


def ensure_manifest(hub: Path | None = None) -> Path:
    hub = hub or hub_dir()
    hub.mkdir(parents=True, exist_ok=True)
    path = paths.manifest_path(hub)
    items = walk_hub(hub)
    doc = {
        "version": 1,
        "updated_at": time.time(),
        "hub": str(hub),
        "entries": items,
    }
    path.write_text(json.dumps(doc, indent=2) + "\n")
    return path


def load_manifest(hub: Path | None = None) -> dict:
    path = paths.manifest_path(hub or hub_dir())
    if not path.exists():
        return {"version": 1, "entries": []}
    try:
        return json.loads(path.read_text())
    except Exception:
        return {"version": 1, "entries": []}
