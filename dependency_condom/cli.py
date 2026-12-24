"""dependency-condom command line interface."""
from __future__ import annotations

import argparse
import json
import os
import py_compile
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

from . import hub as hubmod, override as override_mod, paths, store

MUTATING_TOOLS = {"write", "edit", "apply_patch", "patch", "multiedit", "write_file", "edit_file"}
SHELL_TOOLS = {"bash", "shell", "execute", "run", "terminal"}


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True))


def _resolve_target(raw: str) -> Path:
    raw = raw.strip()
    if raw.startswith("~"):
        return Path(os.path.expanduser(raw))
    return Path(raw)


def cmd_scan(args) -> int:
    hub = Path(args.hub).expanduser() if getattr(args, "hub", None) else None
    res = store.scan(hub=hub, force=args.force)
    if args.json:
        _print(res)
    else:
        print("scanned %(files)s files (%(scanned)s changed, %(reused)s reused) across %(targets)s targets, %(edges)s edges" % res)
    return 0


def cmd_status(args) -> int:
    st = store.status()
    if args.json:
        _print(st)
    else:
        print("hub: %s (exists=%s)  files=%s  edges=%s  engines=%s" % (
            st["hub"], st["hub_exists"], st["graph_files"], st["edges"], st["engines"]))
    return 0


def cmd_deps(args) -> int:
    res = store.check(args.path)
    if args.json:
        _print(res)
        return 0
    print("path: %s" % res["real"])
    print("guarded: %s" % res["guarded"])
    print("engine: %s deep=%s" % (res["engine"], res["deep"]))
    print("dependents (%d):" % res["dependent_count"])
    for dep in res["dependents"]:
        print("  %s:%s (%s) %s" % (dep.get("from"), dep.get("line"), dep.get("kind"), dep.get("literal") or ""))
    print("dependencies (%d):" % len(res["edges"]))
    for e in res["edges"]:
        print("  -> %s:%s (%s) %s%s" % (e.get("kind"), e.get("line"), e.get("to"), e.get("literal") or "",
                                         " [dynamic]" if e.get("dynamic") else ""))
    return 0


def _syntax_check(path: Path) -> list[dict]:
    issues: list[dict] = []
    if not path.exists() or not path.is_file():
        return [{"path": str(path), "error": "missing file"}]
    suffix = path.suffix.lower()
    try:
        if suffix == ".py":
            try:
                py_compile.compile(str(path), doraise=True, cfile=os.devnull)
            except py_compile.PyCompileError as exc:
                issues.append({"path": str(path), "error": str(exc)})
        elif suffix in (".sh", ".bash"):
            proc = subprocess.run(["bash", "-n", str(path)], capture_output=True, timeout=10)
            if proc.returncode != 0:
                issues.append({"path": str(path), "error": proc.stderr.decode("utf-8", "replace").strip()})
        elif suffix in (".json",):
            json.loads(path.read_text(encoding="utf-8", errors="replace"))
        elif suffix in (".yaml", ".yml"):
            try:
                import yaml
                yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
            except ImportError:
                pass
        elif suffix in (".js", ".mjs", ".cjs"):
            text = path.read_text(encoding="utf-8", errors="replace")
            check_path = path
            if suffix == ".js" and re.search(r"(?m)^\s*(?:import|export)\b", text):
                import tempfile
                tmp = Path(tempfile.gettempdir()) / ("dc-check-" + str(os.getpid()) + ".mjs")
                tmp.write_text(text, encoding="utf-8")
                check_path = tmp
            proc = subprocess.run(["node", "--check", str(check_path)], capture_output=True, timeout=10)
            if proc.returncode != 0:
                issues.append({"path": str(path), "error": proc.stderr.decode("utf-8", "replace").strip()})
    except Exception as exc:
        issues.append({"path": str(path), "error": str(exc)})
    return issues


def verify_path(path: Path, hub: Path | None = None) -> dict:
    res = store.check(path, hub=hub)
    issues = _syntax_check(Path(res["real"]))
    # dangling refs: inbound edge literal must still appear in the dependent file
    dangling = []
    for dep in res["dependents"]:
        src = dep.get("from")
        lit = dep.get("literal") or ""
        if not src or not os.path.exists(src):
            continue
        try:
            text = Path(src).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if lit and lit not in text:
            dangling.append({"from": src, "line": dep.get("line"), "literal": lit,
                             "error": "referenced literal no longer present"})
    return {"ok": not issues and not dangling, "path": res["real"], "syntax": issues,
            "dangling": dangling, "dependents": res["dependent_count"]}


def cmd_verify(args) -> int:
    res = verify_path(Path(args.path))
    _print(res)
    return 0 if res["ok"] else 1


def cmd_ping(args) -> int:
    """Out-of-band liveness check for url/port nodes in the graph."""
    import urllib.request
    graph = store.load_graph()
    targets = set()
    for rec in (graph.get("files") or {}).values():
        for e in rec.get("edges") or []:
            to = e.get("to", "")
            if to.startswith("url://"):
                targets.add(to)
    results = []
    for node in sorted(targets)[: args.limit]:
        host_path = node[len("url://"):]
        if not host_path or "." not in host_path.split("/")[0]:
            continue
        url = "https://" + host_path
        try:
            req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "dependency-condom/0.1"})
            with urllib.request.urlopen(req, timeout=4) as resp:
                results.append({"node": node, "status": resp.status, "ok": True})
        except Exception as exc:
            results.append({"node": node, "error": str(exc)[:120], "ok": False})
    _print({"checked": len(results), "results": results})
    return 0


def cmd_rollback(args) -> int:
    res = store.rollback(args.path)
    _print(res)
    return 0 if res.get("ok") else 1


def cmd_backup(args) -> int:
    dest = store.backup(args.path)
    _print({"ok": bool(dest), "backup": str(dest) if dest else None})
    return 0 if dest else 1


def cmd_override(args) -> int:
    target = args.path
    real = os.path.realpath(os.path.expanduser(target))
    grant_path = override_mod.grant(real, session_id=args.session or "", reason=args.reason or "")
    _print({"ok": True, "path": real, "session": args.session or "", "grant": str(grant_path)})
    return 0


def _warn_message(check: dict) -> str:
    lines = [
        "DEPENDENCY-CONDOM WARNING: %s is referenced by %d dependent edge(s)." % (
            check["real"], check["dependent_count"]),
        "Graph: %s" % paths.graph_path(),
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


def cmd_gate(args) -> int:
    """Verdict for a tool about to modify *path*."""
    target = args.path
    hub = Path(args.hub).expanduser() if getattr(args, "hub", None) else None
    real = os.path.realpath(os.path.expanduser(target))
    record = hubmod.is_guarded(real, hub)
    if not record:
        _print({"action": "allow", "reason": "not-guarded", "path": real})
        return 0
    # explicit flag in the tool input already consumed override? check override store
    sid = args.session or ""
    if override_mod.has_override(real, session_id=sid) and args.override_present:
        override_mod.consume_override(real, session_id=sid)
        _print({"action": "allow", "reason": "override-consumed", "path": real})
        return 0
    if args.override_present:
        _print({"action": "allow", "reason": "explicit-override-flag", "path": real})
        return 0
    check = store.check(real, hub=hub)
    if check["dependent_count"] == 0 and not check.get("edges"):
        _print({"action": "allow", "reason": "no-dependents", "path": real})
        return 0
    _print({"action": "warn", "reason": "dependents-exist", "path": real,
            "message": _warn_message(check), "check": check})
    return 2


def _shell_redirect_targets(command: str) -> list[str]:
    """Extract paths written by a shell command."""
    targets: list[str] = []
    # redirections: > file, >> file, &> file, 2> file
    for m in re.finditer(r"(?:^|\s)\d?>>?\s*([^\s;&|]+)", command):
        targets.append(m.group(1).strip("'\""))
    # sed -i ... file
    for m in re.finditer(r"\bsed\b[^;&|]*?\s-i(?:\S*)?\s+(?:[^;&|]*?\s)?([^\s;&|]+)$", command):
        targets.append(m.group(1).strip("'\""))
    # tee [-a] file...
    for m in re.finditer(r"\btee\b((?:\s+-[a-zA-Z]+)*)((?:\s+[^\s;&|]+)+)", command):
        for part in m.group(2).split():
            targets.append(part.strip("'\""))
    # cp/mv src dest : destination last
    for m in re.finditer(r"\b(?:cp|mv|install)\b([^;&|]+)", command):
        parts = [p for p in shlex.split(m.group(1), posix=True) if not p.startswith("-")] if True else []
        if len(parts) >= 2:
            targets.append(parts[-1])
    # dd of=...
    for m in re.finditer(r"\bof=([^\s;&|]+)", command):
        targets.append(m.group(1).strip("'\""))
    # truncate -s ... file
    for m in re.finditer(r"\btruncate\b[^;&|]*?\s+([^\s;&|]+)$", command):
        targets.append(m.group(1).strip("'\""))
    return targets


def cmd_bash_targets(args) -> int:
    cmd = args.command
    hub = Path(args.hub).expanduser() if getattr(args, "hub", None) else None
    found = []
    for raw in _shell_redirect_targets(cmd):
        if not raw or raw.startswith("&") or raw.startswith("/dev/"):
            continue
        cand = _resolve_target(raw)
        real = os.path.realpath(str(cand))
        record = hubmod.is_guarded(real, hub)
        if record:
            found.append({"literal": raw, "path": real, "entry": record.get("entry")})
    # a command that writes INTO the hub by creating files (mkdir/touch/tar/unzip)
    if not found and re.search(r"\b(?:touch|mkdir|unzip|tar|wget|curl)\b", cmd):
        pass
    _print({"targets": found})
    return 0


def cmd_serve(args) -> int:
    from . import mcp_server
    return mcp_server.main()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="dc", description="dependency-condom")
    ap.add_argument("--version", action="store_true")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("scan")
    p.add_argument("--hub")
    p.add_argument("--force", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("status")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("check")
    p.add_argument("path")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_deps)

    p = sub.add_parser("deps")
    p.add_argument("path")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_deps)

    p = sub.add_parser("verify")
    p.add_argument("path")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("ping")
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(func=cmd_ping)

    p = sub.add_parser("rollback")
    p.add_argument("path")
    p.set_defaults(func=cmd_rollback)

    p = sub.add_parser("backup")
    p.add_argument("path")
    p.set_defaults(func=cmd_backup)

    p = sub.add_parser("override")
    p.add_argument("path")
    p.add_argument("--session", default="")
    p.add_argument("--reason", default="")
    p.set_defaults(func=cmd_override)

    p = sub.add_parser("gate")
    p.add_argument("path")
    p.add_argument("--session", default="")
    p.add_argument("--override-present", action="store_true")
    p.add_argument("--hub")
    p.set_defaults(func=cmd_gate)

    p = sub.add_parser("bash-targets")
    p.add_argument("command")
    p.add_argument("--hub")
    p.set_defaults(func=cmd_bash_targets)

    p = sub.add_parser("serve")
    p.set_defaults(func=cmd_serve)
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if getattr(args, "version", False):
        print("dependency-condom 0.1.0")
        return 0
    if not getattr(args, "func", None):
        ap.print_help()
        return 1
    try:
        return args.func(args)
    except Exception as exc:
        sys.stderr.write("dc: %s\n" % exc)
        paths.ensure_cache()
        with open(paths.log_path(), "a") as fh:
            fh.write("%s dc %s error: %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), args.cmd, exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
