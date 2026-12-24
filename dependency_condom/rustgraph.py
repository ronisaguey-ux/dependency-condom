"""Primary parser bridge: rust-graph CLI (per-file and batch), with per-file deep-status detection."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def binary() -> str | None:
    for candidate in (
        os.environ.get("DC_RUST_GRAPH"),
        shutil.which("rust-graph"),
        "/home/roni-saguey/.local/bin/rust-graph",
        os.path.expanduser("~/.local/bin/rust-graph"),
    ):
        if candidate and os.path.exists(candidate):
            return candidate
    return None


def _run(exe: str, directory: str, timeout: float) -> dict:
    proc = subprocess.run(
        [exe, "build", directory, "--stdout", "--no-cache",
         "--max-files", "20000", "--max-file-bytes", "2000000"],
        capture_output=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        return {}
    try:
        return json.loads(proc.stdout.decode("utf-8", "replace") or "{}")
    except Exception:
        return {}


def _per_file(data: dict, rel: str) -> dict:
    sources = data.get("sources") or []
    source = None
    for s in sources:
        if s.get("path") == rel:
            source = s
            break
    if source is None:
        return {"available": True, "deep": False, "imports": [], "source": {}, "parsed_by": ""}
    parsed_by = str(source.get("parsed_by") or "")
    imports = [imp for imp in (data.get("imports") or []) if imp.get("file") == rel]
    return {
        "available": True,
        "deep": parsed_by.startswith("deep"),
        "imports": imports,
        "source": source,
        "parsed_by": parsed_by,
    }


def inspect_file(path: Path, timeout: float = 4.0) -> dict:
    exe = binary()
    if not exe:
        return {"available": False, "deep": False, "imports": [], "source": {}}
    try:
        with tempfile.TemporaryDirectory(prefix="dc-rg-") as tmp:
            target = Path(tmp) / path.name
            target.write_bytes(path.read_bytes())
            data = _run(exe, tmp, timeout)
            if not data:
                return {"available": True, "deep": False, "imports": [], "source": {}}
            return _per_file(data, path.name)
    except Exception as exc:
        return {"available": True, "deep": False, "imports": [], "source": {}, "error": str(exc)}


def batch_inspect(files: dict[str, Path], timeout: float = 90.0) -> dict[str, dict]:
    """Run rust-graph once over a mirror of *files* keyed by unique relative names."""
    exe = binary()
    if not exe or not files:
        return {}
    try:
        with tempfile.TemporaryDirectory(prefix="dc-rgb-") as tmp:
            mirror: dict[str, str] = {}
            for key, path in files.items():
                rel = key.lstrip("/").replace("..", "_")
                dest = Path(tmp) / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                try:
                    dest.write_bytes(path.read_bytes())
                except OSError:
                    continue
                mirror[key] = rel
            data = _run(exe, tmp, timeout)
            if not data:
                return {}
            out = {}
            for key, rel in mirror.items():
                out[key] = _per_file(data, rel)
            return out
    except Exception:
        return {}
