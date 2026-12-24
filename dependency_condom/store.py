"""Dependency graph cache, state and backups."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from pathlib import Path

from . import paths, hub as hubmod


def _hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


_SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "target", "dist", "build",
    "vendor", "sessions", ".cache", "logs", "backups", "overrides", "history",
    "profiles", "browser-profiles", "chrome", "playwright", "tmp",
}
_SCAN_EXT = {
    ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env",
    ".service", ".timer", ".socket", ".html", ".htm", ".rb", ".rs", ".go",
    ".php", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".c", ".pl", ".lua", ".sql",
}


def _allowed_scan_file(fp: Path) -> bool:
    name = fp.name
    suffix = fp.suffix.lower()
    if suffix in _SCAN_EXT:
        return True
    if name.startswith(".env") or name.endswith(".env"):
        return True
    return False


def _iter_scan_files(target_str: str):
    p = Path(target_str)
    if p.is_file():
        if _allowed_scan_file(p):
            yield p
        return
    if p.is_dir():
        for root, dirs, files in os.walk(p):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
            for name in files:
                if not _allowed_scan_file(Path(name)):
                    continue
                fp = Path(root) / name
                try:
                    st = fp.stat()
                    if st.st_size > 2_000_000:
                        continue
                    with open(fp, "rb") as fh:
                        if b"\x00" in fh.read(1024):
                            continue
                except OSError:
                    continue
                yield fp


def load_graph() -> dict:
    gp = paths.graph_path()
    if not gp.exists():
        return {"version": 1, "updated_at": 0, "files": {}, "reverse": {}}
    try:
        return json.loads(gp.read_text())
    except Exception:
        return {"version": 1, "updated_at": 0, "files": {}, "reverse": {}}


def save_graph(graph: dict) -> None:
    paths.ensure_cache()
    graph["updated_at"] = time.time()
    tmp = paths.graph_path().with_suffix(".tmp")
    tmp.write_text(json.dumps(graph, indent=1) + "\n")
    os.replace(tmp, paths.graph_path())


def scan(hub: Path | None = None, *, force: bool = False) -> dict:
    """Scan every guarded target into the AST graph. Incremental by (mtime,size)."""
    from . import parsers
    hub = hub or paths.hub_dir()
    paths.ensure_cache()
    hubmod.ensure_manifest(hub)
    guarded = hubmod.guarded_paths(hub)
    graph = load_graph()
    old_files = graph.get("files") or {}
    new_files: dict[str, dict] = {}
    seen_targets = set()
    scanned = 0
    reused = 0
    pending = []
    for target, record in guarded.items():
        if not target or not os.path.exists(target):
            continue
        seen_targets.add(target)
        for f in _iter_scan_files(target):
            key = os.path.realpath(str(f))
            try:
                st = os.stat(key)
            except OSError:
                continue
            prev = old_files.get(key)
            if (not force and prev and prev.get("mtime") == st.st_mtime
                    and prev.get("size") == st.st_size):
                new_files[key] = prev
                reused += 1
                continue
            pending.append((key, st, record, target))
    rg_map = {}
    if pending:
        from . import rustgraph
        batch_input = {}
        for idx, (key, st, record, target) in enumerate(pending):
            batch_input["d%05d" % idx + "/" + Path(key).name] = Path(key)
        rg_map = rustgraph.batch_inspect(batch_input)
    for idx, (key, st, record, target) in enumerate(pending):
        rg_key = "d%05d" % idx + "/" + Path(key).name
        try:
            res = parsers.extract_edges(Path(key), hub=hub, rg=rg_map.get(rg_key))
        except Exception:
            continue
        new_files[key] = {
            "mtime": st.st_mtime,
            "size": st.st_size,
            "engine": res["engine"],
            "deep": res["deep"],
            "edges": res["edges"],
            "entry": record.get("entry", ""),
            "target": target,
        }
        scanned += 1
    reverse: dict[str, list[dict]] = {}
    for src, rec in new_files.items():
        for e in rec.get("edges") or []:
            dest = e.get("to", "")
            reverse.setdefault(dest, []).append({
                "from": src, "kind": e.get("kind"), "line": e.get("line"),
                "literal": e.get("literal"), "dynamic": e.get("dynamic", False),
            })
    graph["files"] = new_files
    graph["reverse"] = reverse
    graph["hub"] = str(hub)
    save_graph(graph)
    return {
        "hub": str(hub),
        "targets": len(seen_targets),
        "files": len(new_files),
        "scanned": scanned,
        "reused": reused,
        "edges": sum(len(v.get("edges") or []) for v in new_files.values()),
    }


def check(path: str | Path, hub: Path | None = None) -> dict:
    """Find dependents of *path* and the latest AST summary for it."""
    hub = hub or paths.hub_dir()
    target_input = str(path)
    record = hubmod.is_guarded(target_input, hub)
    real = os.path.realpath(target_input)
    graph = load_graph()
    if not graph.get("files"):
        scan(hub)
        graph = load_graph()
    dependents = []
    for dest, sources in (graph.get("reverse") or {}).items():
        dest_real = dest.replace("file://", "", 1) if dest.startswith("file://") else dest
        if dest_real == real or dest == target_input:
            dependents.extend(sources)
        elif dest_real.endswith("/") and real.startswith(dest_real):
            dependents.extend(sources)
    file_rec = (graph.get("files") or {}).get(real)
    own_edges = []
    if file_rec:
        own_edges = file_rec.get("edges") or []
    else:
        if os.path.exists(real) and os.path.isfile(real):
            try:
                from . import parsers
                res = parsers.extract_edges(Path(real), hub=hub)
                own_edges = res["edges"]
                file_rec = {"engine": res["engine"], "deep": res["deep"], "edges": own_edges}
            except Exception:
                pass
    return {
        "path": target_input,
        "real": real,
        "guarded": bool(record),
        "entry": record.get("entry") if record else None,
        "engine": file_rec.get("engine") if file_rec else None,
        "deep": bool(file_rec.get("deep")) if file_rec else False,
        "dependents": dependents,
        "dependent_count": len(dependents),
        "edges": own_edges,
        "graph_updated_at": graph.get("updated_at", 0),
    }


def backup(path: str | Path) -> Path | None:
    p = Path(path)
    if not p.exists() or not p.is_file():
        return None
    paths.ensure_cache()
    real = os.path.realpath(str(p))
    key = hashlib.sha256(real.encode()).hexdigest()[:24]
    bdir = paths.backup_dir() / key
    bdir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = bdir / (stamp + "-" + p.name)
    shutil.copy2(real, dest)
    (bdir / "latest.txt").write_text(str(dest) + "\n")
    (bdir / "path.txt").write_text(real + "\n")
    return dest


def latest_backup(path: str | Path) -> Path | None:
    real = os.path.realpath(str(path))
    key = hashlib.sha256(real.encode()).hexdigest()[:24]
    bdir = paths.backup_dir() / key
    if not bdir.exists():
        return None
    latest = bdir / "latest.txt"
    if latest.exists():
        cand = Path(latest.read_text().strip())
        if cand.exists():
            return cand
    files = sorted(bdir.glob("*-" + Path(real).name))
    return files[-1] if files else None


def rollback(path: str | Path) -> dict:
    real = os.path.realpath(str(path))
    backup_path = latest_backup(real)
    if not backup_path:
        return {"ok": False, "error": "no backup for " + real}
    try:
        p = Path(real)
        if p.exists():
            safety = Path(str(backup_path) + ".pre-rollback")
            shutil.copy2(real, safety)
        shutil.copy2(backup_path, real)
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    scan()
    return {"ok": True, "path": real, "restored_from": str(backup_path)}


def status() -> dict:
    graph = load_graph()
    files = graph.get("files") or {}
    engines: dict[str, int] = {}
    for rec in files.values():
        eng = rec.get("engine", "?")
        engines[eng] = engines.get(eng, 0) + 1
    return {
        "hub": str(paths.hub_dir()),
        "hub_exists": paths.hub_dir().exists(),
        "graph_files": len(files),
        "edges": sum(len(v.get("edges") or []) for v in files.values()),
        "engines": engines,
        "graph_updated_at": graph.get("updated_at", 0),
        "cache": str(paths.cache_dir()),
    }
