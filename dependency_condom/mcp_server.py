"""Minimal MCP stdio server for dependency-condom (newline-delimited JSON-RPC 2.0)."""
from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

from . import __version__, cli, override as override_mod, paths, store

TOOLS = [
    {
        "name": "dc_status",
        "description": "dependency-condom hub/graph status summary",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "dc_scan",
        "description": "Rebuild ast-graph.json over the config hub (incremental by default)",
        "inputSchema": {"type": "object", "properties": {
            "force": {"type": "boolean"},
            "hub": {"type": "string"},
        }},
    },
    {
        "name": "dc_deps",
        "description": "Inbound dependents and outbound dependencies for a file or path",
        "inputSchema": {"type": "object", "properties": {
            "path": {"type": "string"},
        }, "required": ["path"]},
    },
    {
        "name": "dc_verify",
        "description": "Syntax and dangling-reference checks for a file and its direct dependents",
        "inputSchema": {"type": "object", "properties": {
            "path": {"type": "string"},
        }, "required": ["path"]},
    },
    {
        "name": "dc_override",
        "description": "Grant a one-shot explicit override for editing a guarded hub file",
        "inputSchema": {"type": "object", "properties": {
            "path": {"type": "string"},
            "session": {"type": "string"},
            "reason": {"type": "string"},
        }, "required": ["path"]},
    },
    {
        "name": "dc_rollback",
        "description": "Restore the latest backup of a guarded file",
        "inputSchema": {"type": "object", "properties": {
            "path": {"type": "string"},
        }, "required": ["path"]},
    },
    {
        "name": "dc_ping",
        "description": "Out-of-band HTTP liveness check for external URL nodes (never called in the hook)",
        "inputSchema": {"type": "object", "properties": {
            "limit": {"type": "integer"},
        }},
    },
    {
        "name": "dc_gate",
        "description": "Check whether an edit to a path is allowed, warned, or blocked",
        "inputSchema": {"type": "object", "properties": {
            "path": {"type": "string"},
            "session": {"type": "string"},
            "override": {"type": "boolean"},
        }, "required": ["path"]},
    },
]


def _call(name: str, args: dict) -> dict:
    args = args or {}
    if name == "dc_status":
        return store.status()
    if name == "dc_scan":
        hub = Path(args["hub"]).expanduser() if args.get("hub") else None
        return store.scan(hub=hub, force=bool(args.get("force")))
    if name in ("dc_deps", "dc_check"):
        return store.check(args["path"])
    if name == "dc_verify":
        return cli.verify_path(Path(args["path"]))
    if name == "dc_override":
        real = str(Path(args["path"]).expanduser().resolve())
        gp = override_mod.grant(real, session_id=args.get("session", ""), reason=args.get("reason", ""))
        return {"ok": True, "path": real, "grant": str(gp)}
    if name == "dc_rollback":
        return store.rollback(args["path"])
    if name == "dc_ping":
        import types
        ns = types.SimpleNamespace(limit=int(args.get("limit", 20)))
        # capture stdout from cmd_ping by calling it directly
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cli.cmd_ping(ns)
        return json.loads(buf.getvalue())
    if name == "dc_gate":
        real = str(Path(args["path"]).expanduser().resolve())
        return {
            "path": real,
            "guarded": store.hubmod.is_guarded(real) is not None,
            "check": store.check(real),
        }
    raise ValueError("unknown tool: " + name)


def handle(msg: dict) -> dict | None:
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "dependency-condom", "version": __version__},
        }}
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name", "")
        args = params.get("arguments") or {}
        try:
            result = _call(name, args)
            text = json.dumps(result, indent=2, sort_keys=True)
            is_err = False
        except Exception as exc:
            text = "error: %s\n%s" % (exc, traceback.format_exc())
            is_err = True
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "content": [{"type": "text", "text": text}],
            "isError": is_err,
        }}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found: " + str(method)}}


def main() -> int:
    paths.ensure_cache()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        try:
            resp = handle(msg)
        except Exception as exc:
            resp = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32603, "message": str(exc)}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
