"""Secret redaction: local regex always; shengcun scanner optional (slow CLI)."""
from __future__ import annotations

import os
import re
import shutil
import subprocess

_PATTERNS = [
    (re.compile(r"sk-[A-Za-z0-9_-]{16,}"), "[REDACTED]"),
    (re.compile(r"oc_sk_[A-Za-z0-9_-]{8,}"), "[REDACTED]"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "[REDACTED]"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), "[REDACTED]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED]"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{12,}"), "Bearer [REDACTED]"),
    (re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b"), "[REDACTED_TELEGRAM_TOKEN]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)bot\d{6,}:[A-Za-z0-9_-]{20,}"), "bot[REDACTED]"),
]

_CUE_RX = re.compile(
    r"(?i)(?:sk-|oc_sk_|ghp_|github_pat_|AKIA|Bearer |\bbot\d{5,}:|PRIVATE KEY|password|passwd|token|secret|api[_-]?key|credential)")


def _regex_redact(text: str) -> str:
    for rx, repl in _PATTERNS:
        text = rx.sub(repl, text)
    return text


def _shengcun_binary() -> str | None:
    for candidate in (
        os.environ.get("SHENGCUN_BIN"),
        "/home/roni-saguey/.local/bin/shengcun",
        shutil.which("shengcun"),
    ):
        if candidate and os.path.exists(candidate):
            return candidate
    return None


def redact_text(text: str, *, use_shengcun: bool | None = None) -> str:
    """Redact secrets.  shengcun runs only when DC_USE_SHENGCUN=1 (its CLI is slow)."""
    if not text:
        return text
    if use_shengcun is None:
        use_shengcun = os.environ.get("DC_USE_SHENGCUN") == "1"
    if use_shengcun and os.environ.get("DC_NO_SHENGCUN") != "1" and _CUE_RX.search(text):
        binary = _shengcun_binary()
        if binary:
            try:
                proc = subprocess.run(
                    [binary, "secrets", "--stdin", "--redact"],
                    input=text.encode("utf-8", "replace"),
                    capture_output=True,
                    timeout=5,
                )
                if proc.returncode == 0 and proc.stdout:
                    out = proc.stdout.decode("utf-8", "replace")
                    if out.endswith("\n") and not text.endswith("\n"):
                        out = out[:-1]
                    return _regex_redact(out)
            except Exception:
                pass
    return _regex_redact(text)


def redact_obj(value):
    """Recursively redact strings in a JSON-like object."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_obj(v) for v in value]
    if isinstance(value, dict):
        return {k: redact_obj(v) for k, v in value.items()}
    return value
