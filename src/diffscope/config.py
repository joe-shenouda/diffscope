"""Zero-dependency TOML config loader for .diffscope.toml (Python 3.10+)."""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

DEFAULT_NOISE_GLOBS: tuple[str, ...] = (
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Cargo.lock", "Gemfile.lock", "go.sum", "composer.lock",
    "*.min.js", "*.min.css", "*.map", "*.snap", "*.pb.go", "*_pb2.py",
)


@dataclass(frozen=True)
class DiffscopeConfig:
    workspace_root: Path
    fail_on: str = "critical"
    collapse_noise: bool = True
    noise_globs: tuple[str, ...] = DEFAULT_NOISE_GLOBS
    ignore_globs: tuple[str, ...] = ()
    disabled_rules: tuple[str, ...] = ()
    pg_analyzer_script: str = ""
    web_port: int = 8765
    config_file: Path | None = None


def load_ignore_patterns(workspace_root: Path) -> tuple[str, ...]:
    """Load glob patterns from .diffscopeignore (ignores blank lines and # comments)."""
    ignore_path = workspace_root / ".diffscopeignore"
    if not ignore_path.is_file():
        return ()
    patterns: list[str] = []
    for raw_line in ignore_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return tuple(dict.fromkeys(patterns))


def _strip_comment(val: str) -> str:
    q, esc = None, False
    for i, ch in enumerate(val):
        if esc:
            esc = False
            continue
        if ch == "\\" and q == '"':
            esc = True
            continue
        if ch in ('"', "'"):
            q = ch if q is None else (None if q == ch else q)
        elif ch == "#" and q is None:
            return val[:i].strip()
    return val.strip()


_SECTION_RE = re.compile(r"^\[([A-Za-z0-9_.-]+)\]\s*(?:#.*)?$")
_INT_RE = re.compile(r"-?\d+")


def _parse_toml_fallback(text: str) -> dict[str, Any]:
    """Best-effort TOML subset parser used only when tomllib is unavailable (Python 3.10)."""
    data: dict[str, Any] = {}
    cur: dict[str, Any] = data
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i].strip()
        i += 1
        if not raw or raw.startswith("#"):
            continue
        m = _SECTION_RE.match(raw)
        if m:
            node = data
            for part in m.group(1).split("."):
                node = node.setdefault(part, {})
            cur = node
            continue
        if "=" not in raw:
            continue
        k, v = raw.split("=", 1)
        k, v = k.strip().strip('"').strip("'"), v.strip()
        if v.startswith("[") and not _strip_comment(v).endswith("]"):
            buf = [v]
            while i < len(lines):
                nxt = _strip_comment(lines[i].strip())
                i += 1
                if nxt:
                    buf.append(nxt)
                    if nxt.endswith("]"):
                        break
            v = " ".join(buf)
        else:
            v = _strip_comment(v)
        if v in ("true", "false"):
            cur[k] = v == "true"
        elif _INT_RE.fullmatch(v):
            cur[k] = int(v)
        else:
            try:
                cur[k] = ast.literal_eval(v)
            except Exception:
                cur[k] = v.strip('"').strip("'")
    return data


def load_config(workspace_root: Path | None = None) -> DiffscopeConfig:
    root = (workspace_root or Path.cwd()).resolve()
    ignore_globs = load_ignore_patterns(root)
    cfg_path = root / ".diffscope.toml"
    if not cfg_path.is_file():
        return DiffscopeConfig(workspace_root=root, ignore_globs=ignore_globs)
    txt = cfg_path.read_text(encoding="utf-8")
    raw = tomllib.loads(txt) if tomllib is not None else _parse_toml_fallback(txt)
    rv = raw.get("review", {})
    extra_noise = tuple(str(g) for g in rv.get("noise_globs", ()))
    return DiffscopeConfig(
        workspace_root=root,
        fail_on=str(rv.get("fail_on", "critical")).lower(),
        collapse_noise=bool(rv.get("collapse_noise", True)),
        noise_globs=tuple(dict.fromkeys((*DEFAULT_NOISE_GLOBS, *extra_noise))),
        ignore_globs=ignore_globs,
        disabled_rules=tuple(str(r).upper() for r in rv.get("disabled_rules", ())),
        pg_analyzer_script=str(rv.get("pg_analyzer_script", "")),
        web_port=int(rv.get("web_port", 8765)),
        config_file=cfg_path,
    )
