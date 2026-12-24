"""Dependency edge extraction: rust-graph primary, tree-sitter fallback, literal scans."""
from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from . import rustgraph, secrets
from .paths import hub_dir

LANG_BY_EXT = {
    ".py": "python", ".sh": "bash", ".bash": "bash", ".zsh": "bash",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".json": "json", ".yaml": "yaml", ".yml": "yaml",
    ".html": "html", ".htm": "html", ".service": "systemd", ".timer": "systemd",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".h": "cpp", ".hpp": "cpp",
    ".c": "c", ".rb": "ruby", ".rs": "rust", ".go": "go", ".php": "php",
}

_TS_MODULES = {
    "bash": "tree_sitter_bash", "python": "tree_sitter_python", "json": "tree_sitter_json",
    "yaml": "tree_sitter_yaml", "javascript": "tree_sitter_javascript",
    "typescript": "tree_sitter_typescript", "html": "tree_sitter_html",
}

_URL_RX = re.compile(r"https?://[^\s'\"<>\x60)]+")
_LOCAL_PORT_RX = re.compile(r"(?<!://)\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]):(\d{2,5})(/[^\s'\"<>\x60)]*)?")
_PATHISH_RX = re.compile(r"['\"\x60]([^'\"\x60\n]{1,300})['\"\x60]")
_REL_PATH_RX = re.compile(r"(?<![\w/])((?:\.{1,2}/|/home/|/etc/|/opt/|/srv/|/var/|/usr/)[^\s'\"<>;|&)]+)")
_ABS_ROUTE_RX = re.compile(r"['\"\x60](/[A-Za-z0-9_.\-/]{1,120}(?:\?[^'\"\x60]*)?)['\"\x60]")

_IMPORT_PATTERNS = [
    ("python", re.compile(r"(?m)^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+(?:\s*,\s*[\w.]+)*))")),
    ("js", re.compile(r"(?:import|export)\s+(?:[^'\"\n]*?\s+from\s+)?['\"]([^'\"]+)['\"]|require\(\s*['\"]([^'\"]+)['\"]\s*\)|import\(\s*['\"]([^'\"]+)['\"]\s*\)")),
    ("cpp", re.compile(r"(?m)^\s*#\s*include\s*[\"<]([^\">]+)[\">]")),
    ("bash", re.compile(r"(?m)(?:^|[;&|]\s*)(?:source|\.)\s+(['\"]?)([^\s'\";&|]+)\1|(?:^|[;&|]\s*)(?:bash|sh|python3?|node)\s+(['\"]?)([^\s'\";&|]+)\3")),
    ("ruby", re.compile(r"require(?:_relative)?\s*\(?\s*['\"]([^'\"]+)['\"]")),
    ("rust", re.compile(r"include(?:_str)?!\s*\(\s*\"([^\"]+)\"")),
]


def _lang_for(path: Path) -> str:
    return LANG_BY_EXT.get(path.suffix.lower(), "")


def _ts_string_nodes(text: str, lang: str) -> list[str] | None:
    module_name = _TS_MODULES.get(lang)
    if not module_name:
        return None
    try:
        import tree_sitter
        mod = __import__(module_name)
        language = tree_sitter.Language(mod.language())
        parser = tree_sitter.Parser(language)
        tree = parser.parse(text.encode("utf-8", "replace"))
    except Exception:
        return None
    raw = text.encode("utf-8", "replace")
    found: list[str] = []

    def walk(node):
        t = node.type
        if t in ("string", "string_literal", "interpreted_string_literal", "raw_string_literal",
                 "template_string", "string_content", "quoted_string", "double_quoted_string",
                 "single_quoted_string", "heredoc_body"):
            found.append(raw[node.start_byte:node.end_byte].decode("utf-8", "replace"))
            return
        for child in node.children:
            walk(child)

    walk(tree.root_node)
    return found


def _norm_url(literal: str) -> tuple[str, bool]:
    dynamic = any(token in literal for token in ("$" + "{", "{{", "%(", "%s", "<"))
    clean = secrets._regex_redact(literal)
    clean = re.sub(r"/bot[0-9]+:[A-Za-z0-9_-]+", "/bot[REDACTED]", clean)
    clean = re.sub(r"/bot\[REDACTED[^\]]*\]", "/bot[REDACTED]", clean)
    try:
        parts = urlsplit(clean)
        host = parts.hostname or ""
        port = parts.port
    except Exception:
        return "url://" + clean.split("://", 1)[-1][:120], dynamic
    path = parts.path or ""
    if host in ("localhost", "127.0.0.1", "0.0.0.0", "::1"):
        suffix = (":" + str(port)) if port else ""
        return "port://" + host + suffix + path, dynamic
    suffix = (":" + str(port)) if port else ""
    return "url://" + host + suffix + path, dynamic


def _resolve_local(raw: str, source: Path, lang: str, hub: Path) -> str | None:
    raw = raw.strip().strip("'\"")
    if not raw or raw.startswith(("http://", "https://", "data:", "mailto:", "#", "file://")):
        return None
    if raw.startswith("~/"):
        candidate = Path(os.path.expanduser(raw))
    elif raw.startswith("/"):
        candidate = Path(raw)
    else:
        candidate = source.parent / raw
    candidates = [candidate]
    if lang in ("js", "javascript", "typescript"):
        if not candidate.suffix:
            for ext in (".js", ".ts", ".jsx", ".tsx", ".json", ".mjs", ".cjs"):
                candidates.append(Path(str(candidate) + ext))
            for ext in (".js", ".ts", ".jsx", ".tsx"):
                candidates.append(candidate / ("index" + ext))
    if lang == "python":
        rel = raw.replace(".", "/")
        for root in (source.parent, hub):
            candidates.append(root / (rel + ".py"))
            candidates.append(root / rel / "__init__.py")
    if lang == "cpp" or lang == "c":
        for root in (source.parent, Path("/usr/include")):
            candidates.append(root / raw)
    for cand in candidates:
        try:
            if cand.exists():
                return "file://" + os.path.realpath(cand)
        except OSError:
            continue
    if lang in ("js", "javascript", "typescript", "html"):
        if raw.startswith(("./", "../", "~/")):
            return "file://" + os.path.normpath(str(candidate))
        return None
    if raw.startswith(("./", "../", "/", "~/")) or "/" in raw:
        return "file://" + os.path.normpath(str(candidate))
    return None


def _literal_edges(text: str, source: Path, lang: str, hub: Path,
                   string_nodes: list[str] | None) -> list[dict]:
    edges: list[dict] = []
    seen: set[tuple[str, str, int]] = set()

    def add(to: str, kind: str, line: int, literal: str = "", dynamic: bool = False):
        key = (to, kind, line)
        if key in seen:
            return
        seen.add(key)
        edges.append({"to": to, "kind": kind, "line": line,
                      "literal": secrets._regex_redact(literal)[:160], "dynamic": bool(dynamic)})

    def line_of(offset: int) -> int:
        return text.count("\n", 0, max(0, offset)) + 1

    for m in _URL_RX.finditer(text):
        lit = m.group(0).rstrip(".,;)]}\"'")
        node, dyn = _norm_url(lit)
        kind = "port" if node.startswith("port://") else "url"
        add(node, kind, line_of(m.start()), lit, dyn)

    for m in _LOCAL_PORT_RX.finditer(text):
        prefix = "localhost" if "localhost" in m.group(0) else m.group(0).split(":")[0]
        path = (m.group(2) or "").split("?", 1)[0].split("#", 1)[0]
        add("port://" + prefix + ":" + m.group(1) + path, "port", line_of(m.start()), m.group(0), False)

    chunks = string_nodes if string_nodes is not None else [m.group(0) for m in _PATHISH_RX.finditer(text)]
    for raw in chunks:
        cleaned = raw.strip().strip("'\"\x60")
        if not cleaned or len(cleaned) > 260:
            continue
        if "/" in cleaned or cleaned.startswith((".", "~")):
            if any(c in cleaned for c in (" ", "\t", "\n")) and not cleaned.startswith(("./", "../", "/", "~")):
                continue
            if cleaned.startswith(("http://", "https://", "file://")):
                continue
            to = _resolve_local(cleaned, source, lang, hub)
            if to:
                pos = text.find(cleaned[:40])
                add(to, "file", line_of(pos if pos >= 0 else 0), cleaned, False)

    for m in _REL_PATH_RX.finditer(text):
        raw = m.group(1).rstrip(".,;)]}")
        to = _resolve_local(raw, source, lang, hub)
        if to:
            add(to, "file", line_of(m.start()), raw, False)

    if lang in ("js", "javascript", "typescript", "html"):
        for m in _ABS_ROUTE_RX.finditer(text):
            route = m.group(1).split("?", 1)[0].split("#", 1)[0]
            add("web://" + route, "web", line_of(m.start()), route, False)

    for plang, rx in _IMPORT_PATTERNS:
        if plang == "python" and lang != "python":
            continue
        if plang == "js" and lang not in ("javascript", "typescript"):
            continue
        if plang == "cpp" and lang not in ("cpp", "c"):
            continue
        if plang == "bash" and lang != "bash":
            continue
        if plang == "ruby" and lang != "ruby":
            continue
        if plang == "rust" and lang != "rust":
            continue
        for m in rx.finditer(text):
            raw = next((g for g in m.groups() if g), "")
            if not raw:
                continue
            mods = [x.strip() for x in raw.split(",")] if plang == "python" and "," in raw else [raw.strip()]
            for mod in mods:
                if not mod:
                    continue
                to = _resolve_local(mod, source, plang, hub)
                if to:
                    add(to, "import", line_of(m.start()), mod, False)
    return edges


def extract_edges(path: Path, hub: Path | None = None, rg: dict | None = None) -> dict:
    """Extract dependency edges for one file.

    Returns {"edges": [...], "engine": "rust-graph|tree-sitter|regex", "deep": bool}.
    """
    hub = hub or hub_dir()
    text = secrets._regex_redact(path.read_text(encoding="utf-8", errors="replace"))
    lang = _lang_for(path)

    if rg is None:
        rg = rustgraph.inspect_file(path)
    deep_ok = bool(rg.get("deep")) if rg.get("available") else False
    ts_nodes = None if deep_ok else _ts_string_nodes(text, lang)
    if deep_ok:
        engine = "rust-graph"
    elif ts_nodes is not None:
        engine = "tree-sitter"
    else:
        engine = "regex"
    edges = _literal_edges(text, path, lang, hub, ts_nodes)

    if rg.get("available"):
        for imp in rg.get("imports") or []:
            raw = str(imp.get("module") or imp.get("name") or "").strip()
            if not raw:
                continue
            target = _resolve_local(raw, path, lang, hub)
            if target:
                edges.append({
                    "to": target, "kind": "import",
                    "line": int(imp.get("line") or 0),
                    "literal": secrets._regex_redact(raw)[:160], "dynamic": False,
                })
    dedup = {}
    for e in edges:
        dedup[(e["to"], e["kind"], e["line"], e.get("literal", ""))] = e
    return {"edges": list(dedup.values()), "engine": engine, "deep": deep_ok}
