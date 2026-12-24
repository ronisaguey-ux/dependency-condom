"""Low-latency paths for plugin hooks (standalone: stdlib only, no package imports)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time


def _hub() -> str:
    return os.path.expanduser(os.environ.get("DC_HUB") or "~/config-hub")


def _cache() -> str:
    return os.path.expanduser(os.environ.get("DC_HOME") or "~/.cache/dependency-condom")


def _graph_path() -> str:
    return os.path.join(_cache(), "ast-graph.json")


def _log_error(msg: str) -> None:
    try:
        c = _cache()
        os.makedirs(c, exist_ok=True)
        with open(os.path.join(c, "error.log"), "a") as fh:
            fh.write(time.strftime("%Y-%m-%dT%H:%M:%S") + " " + msg + "\n")
    except Exception:
        pass


def _walk_hub(hub: str) -> list[dict]:
    out: list[dict] = []
    if not os.path.exists(hub):
        return out
    for root, dirs, files in os.walk(hub):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in list(dirs) + files:
            if name == "manifest.json" and root == hub:
                continue
            p = os.path.join(root, name)
            rel = os.path.relpath(p, hub)
            if os.path.islink(p):
                out.append({"entry": rel, "kind": "symlink", "link": p, "target": os.path.realpath(p)})
                if name in dirs:
                    dirs.remove(name)
            elif os.path.isfile(p):
                out.append({"entry": rel, "kind": "file", "link": p, "target": os.path.realpath(p)})
    return out


def _guarded(real: str, hub: str) -> dict | None:
    mpath = os.path.join(hub, "manifest.json")
    entries = None
    if os.path.exists(mpath):
        try:
            entries = json.load(open(mpath)).get("entries") or []
        except Exception:
            entries = None
    if entries is None:
        entries = _walk_hub(hub)
    for rec in entries:
        target = rec.get("target") or ""
        if not target:
            continue
        if real == target:
            return rec
        if os.path.isdir(target) and (real.startswith(target.rstrip("/") + "/")):
            return rec
    return None


def _override_path(real: str, sid: str) -> str:
    key = hashlib.sha256(((sid or "*") + "\x00" + real).encode("utf-8", "utf-8" if False else "strict")).hexdigest()[:32]
    return os.path.join(_cache(), "overrides", key + ".json")


def _override_candidates(real: str, sid: str) -> list[str]:
    out = [_override_path(real, sid)]
    if sid:
        out.append(_override_path(real, ""))
    return out


def _has_override(real: str, sid: str) -> bool:
    return any(os.path.exists(p) for p in _override_candidates(real, sid))


def _consume_override(real: str, sid: str) -> bool:
    for p in _override_candidates(real, sid):
        if os.path.exists(p):
            try:
                os.unlink(p)
            except OSError:
                pass
            return True
    return False


def _check(real: str) -> dict:
    gp = _graph_path()
    graph = {}
    if os.path.exists(gp):
        try:
            graph = json.load(open(gp))
        except Exception:
            graph = {}
    dependents = []
    for dest, sources in (graph.get("reverse") or {}).items():
        d = dest[7:] if dest.startswith("file://") else dest
        if d == real or (d.endswith("/") and real.startswith(d)):
            dependents.extend(sources)
    rec = (graph.get("files") or {}).get(real) or {}
    return {
        "path": real,
        "real": real,
        "guarded": True,
        "engine": rec.get("engine"),
        "deep": bool(rec.get("deep")),
        "dependents": dependents,
        "dependent_count": len(dependents),
        "edges": rec.get("edges") or [],
        "graph_updated_at": graph.get("updated_at", 0),
    }


def _warn_message(check: dict) -> str:
    lines = [
        "DEPENDENCY-CONDOM WARNING: %s is referenced by %d dependent edge(s)." % (
            check["real"], check["dependent_count"]),
        "Graph: " + _graph_path(),
        "Latest AST (%s, deep=%s):" % (check.get("engine"), check.get("deep")),
    ]
    for e in check.get("edges", [])[:15]:
        lines.append("  -> %s (%s line %s)%s" % (e.get("to"), e.get("kind"), e.get("line"),
                                                 " [dynamic]" if e.get("dynamic") else ""))
    lines.append("Dependents:")
    for d in check.get("dependents", [])[:25]:
        lines.append("  <- %s:%s (%s) %s" % (d.get("from"), d.get("line"), d.get("kind"), d.get("literal") or ""))
    if check.get("dependent_count", 0) == 0 and not check.get("edges"):
        lines.append("  (none)")
    lines.append(
        "Verify that this edit does not break the listed local or web dependents. Update them if you rename a key, path, port, route, or export. "
        "Re-run with an explicit override to proceed: pass the override flag in the tool input (override=true) or run "
        "\"dc override <path> --session <id>\" first.")
    return "\n".join(lines)


def gate(args: list[str]) -> int:
    target = args[0] if args else ""
    sid = ""
    override_present = False
    hub = _hub()
    i = 1
    while i < len(args):
        if args[i] == "--session" and i + 1 < len(args):
            sid = args[i + 1]; i += 2
        elif args[i] == "--override-present":
            override_present = True; i += 1
        elif args[i] == "--hub" and i + 1 < len(args):
            hub = os.path.expanduser(args[i + 1]); i += 2
        else:
            i += 1
    real = os.path.realpath(os.path.expanduser(target))
    record = _guarded(real, hub)
    if not record:
        print(json.dumps({"action": "allow", "reason": "not-guarded", "path": real}))
        return 0
    if override_present and _has_override(real, sid):
        _consume_override(real, sid)
        print(json.dumps({"action": "allow", "reason": "override-consumed", "path": real}))
        return 0
    if override_present:
        print(json.dumps({"action": "allow", "reason": "explicit-override-flag", "path": real}))
        return 0
    check = _check(real)
    if check["dependent_count"] == 0 and not check.get("edges"):
        print(json.dumps({"action": "allow", "reason": "no-dependents", "path": real}))
        return 0
    print(json.dumps({"action": "warn", "reason": "dependents-exist", "path": real,
                      "message": _warn_message(check), "check": check}))
    return 2


def bash_targets(args: list[str]) -> int:
    cmd = args[0] if args else ""
    hub = _hub()
    if "--hub" in args:
        idx = args.index("--hub")
        if idx + 1 < len(args):
            hub = os.path.expanduser(args[idx + 1])
    targets = []

    def add(raw: str):
        raw = (raw or "").strip("'\"")
        if not raw or raw.startswith("&") or raw.startswith("/dev/"):
            return
        real = os.path.realpath(os.path.expanduser(raw))
        rec = _guarded(real, hub)
        if rec:
            targets.append({"literal": raw, "path": real, "entry": rec.get("entry")})

    for m in re.finditer(r"(?:^|\s)\d?>>?\s*([^\s;&|]+)", cmd):
        add(m.group(1))
    for m in re.finditer(r"\bsed\b[^;&|]*?\s-i(?:\S*)?\s+(?:[^;&|]*?\s)?([^\s;&|]+)$", cmd):
        add(m.group(1))
    for m in re.finditer(r"\btee\b((?:\s+-[a-zA-Z]+)*)((?:\s+[^\s;&|]+)+)", cmd):
        for part in m.group(2).split():
            add(part)
    for m in re.finditer(r"\b(?:cp|mv|install)\b([^;&|]+)", cmd):
        parts = [p for p in m.group(1).split() if not p.startswith("-")]
        if len(parts) >= 2:
            add(parts[-1])
    for m in re.finditer(r"\bof=([^\s;&|]+)", cmd):
        add(m.group(1))
    for m in re.finditer(r"\btruncate\b[^;&|]*?\s+([^\s;&|]+)$", cmd):
        add(m.group(1))
    print(json.dumps({"targets": targets}))
    return 0


def main_fast(argv: list[str]) -> int:
    cmd = argv[0] if argv else ""
    rest = argv[1:]
    try:
        if cmd == "gate":
            return gate(rest)
        if cmd == "bash-targets":
            return bash_targets(rest)
    except Exception as exc:
        _log_error("fast %s error: %s" % (cmd, exc))
        return 1
    return 1
