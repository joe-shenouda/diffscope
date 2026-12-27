"""Semantic noise classifier, Python AST diff analyzer, and DS001-DS010 risk detectors."""
from __future__ import annotations

import ast
import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path

from diffscope.config import DiffscopeConfig
from diffscope.models import FileDiff, RiskFinding

ASSERT_RE = re.compile(
    r"\b(?:assert|assertEqual|assertTrue|assertFalse|assertRaises|expect|toEqual|toBe|assert_eq)\b"
    r"|\bt\.(?:Errorf|Fatal)\b"
)
SKIP_TEST_RE = re.compile(r"@pytest\.mark\.skip|@unittest\.skip|\b(?:it|test|describe)\.skip\(|\bpytest\.skip\(")
SWALLOWED_ERR_RE = re.compile(
    r"except\s*(?:Exception\b[^:]*)?:\s*(?:pass|\.\.\.)\s*$|catch\s*(?:\([^)]*\))?\s*\{\s*\}|_\s*=\s*err\b"
)
AUTH_MARKER_RE = re.compile(r"@(?:login_required|require_auth|authenticated|permission_required|roles_allowed)|\b(?:requireAuth|verifyToken|checkPermission|isAuthorized|authorize\(|csrfProtect)\b", re.I)
AUTH_BYPASS_RE = re.compile(r"verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|AllowAny|Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]?\*|skip_auth\s*=\s*True", re.I)
DANGEROUS_SINK_RE = re.compile(r"\b(?:eval|exec)\s*\(|subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True|dangerouslySetInnerHTML|innerHTML\s*=|pickle\.loads\(|yaml\.load\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)", re.I)
SECRET_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\b(?:ghp|gho|ghs)_[A-Za-z0-9_]{36,}\b|\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}\b|\bsk_live_[0-9a-zA-Z]{24,}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
DEBUG_BYPASS_RE = re.compile(r"\bDEBUG\s*=\s*True\b|sslmode\s*=\s*disable\b|--no-verify\b")
JS_TS_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
JS_EXPORT_FN_RE = re.compile(
    r"^\s*export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)"
)
JS_EXPORT_ARROW_RE = re.compile(
    r"^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:<[^>]*>)?\s*\(([^)]*)\)\s*(?::[^=]+)?=>"
)
SQL_LOCK_RULES = (
    (re.compile(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)", re.I), "Blocking CREATE INDEX without CONCURRENTLY"),
    (re.compile(r"\bALTER\s+TABLE\b[^\n]*\bADD\s+CONSTRAINT\b(?![^\n]*\bNOT\s+VALID\b)", re.I), "Blocking ADD CONSTRAINT without NOT VALID"),
    (re.compile(r"\bDROP\s+TABLE\b", re.I), "Destructive DROP TABLE statement"),
    (re.compile(r"\bTRUNCATE\s+TABLE?\b", re.I), "Destructive TRUNCATE statement"),
    (re.compile(r"\bALTER\s+TABLE\b[^\n]*\bALTER\s+COLUMN\b[^\n]*\bTYPE\b", re.I), "Table-rewriting ALTER COLUMN TYPE"),
)
SQLI_RE = re.compile(
    r"(?:\.execute|\.executemany|\.query)\s*\(\s*(?:f['\"].*?\b(?:SELECT|INSERT|UPDATE|DELETE)\b.*?\{|`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|['\"][^'\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*['\"]\s*(?:\+|%|\.format\s*\())",
    re.I,
)
IAC_EXPOSURE_RE = re.compile(
    r"(?:cidr_blocks|source_ranges)\s*[:=]\s*\[[^\]]*['\"]0\.0\.0\.0/0['\"]|privileged\s*:\s*true\b|hostNetwork\s*:\s*true\b|allow_public_access\s*=\s*true\b|acl\s*=\s*['\"]public-read(?:-write)?['\"]",
    re.I,
)
AI_PLACEHOLDER_RE = re.compile(
    r"(?://|#)\s*\.\.\.\s*(?:existing code|rest of|remaining|omitted)|raise\s+NotImplementedError\b|\bTODO\s*:\s*(?:implement|security|auth|fixme)\b",
    re.I,
)
WEAK_CRYPTO_RE = re.compile(
    r"\bhashlib\.(?:md5|sha1)\s*\(|\bcrypto\.createHash\s*\(\s*['\"](?:md5|sha1)['\"]|MODE_ECB\b|ssl\.PROTOCOL_(?:SSLv2|SSLv3|TLSv1\b)",
    re.I,
)
COMMENT_ONLY_RE = re.compile(r"^\s*(?:#|//|/\*|\*|\*/|--|$)")


def _matches_glob(path: str, base: str, pattern: str) -> bool:
    pat = pattern.strip().replace("\\", "/")
    if not pat:
        return False
    if pat.endswith("/"):
        prefix = pat.rstrip("/")
        return path == prefix or path.startswith(prefix + "/") or f"/{prefix}/" in f"/{path}"
    if fnmatch.fnmatch(base, pat) or fnmatch.fnmatch(path, pat):
        return True
    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        if path == prefix or path.startswith(prefix + "/"):
            return True
    if pat.startswith("**/"):
        tail = pat[3:]
        if fnmatch.fnmatch(path, tail) or fnmatch.fnmatch(base, tail):
            return True
    return False


def _is_whitespace_or_comment_only(fd: FileDiff) -> str:
    if fd.status == "R" and not fd.hunks:
        return f"pure rename ({fd.similarity_pct}% identical)"
    if fd.is_binary:
        return "binary asset"
    if not fd.hunks:
        return "metadata-only change"
    added = [l.text for h in fd.hunks for l in h.added_lines]
    removed = [l.text for h in fd.hunks for l in h.removed_lines]
    if all(COMMENT_ONLY_RE.match(t) for t in added + removed):
        return "comment/blank-line-only change"
    if [re.sub(r"\s+", "", t) for t in added if t.strip()] == [re.sub(r"\s+", "", t) for t in removed if t.strip()]:
        return "whitespace/formatting-only diff"
    return ""


def classify_file_bucket(fd: FileDiff, config: DiffscopeConfig) -> tuple[str, bool, str]:
    path = fd.display_path.replace("\\", "/")
    base, low = path.rsplit("/", 1)[-1], path.lower()
    for glob in config.ignore_globs:
        if _matches_glob(path, base, glob):
            return "NOISE", True, f"diffscopeignore ({glob})"
    if config.collapse_noise:
        for glob in config.noise_globs:
            if _matches_glob(path, base, glob):
                return "NOISE", True, f"matches noise glob ({glob})"
        mech = _is_whitespace_or_comment_only(fd)
        if mech:
            return "NOISE", True, mech
    if any(k in low for k in ("auth", "security", "rbac", "oauth", "jwt", "session", "perm", "crypto", "policy")):
        return "SECURITY_AUTH", False, ""
    if low.endswith(".sql") or "migration" in low or "alembic" in low or "prisma/migrations" in low:
        return "DATABASE_MIGRATION", False, ""
    if any(k in low for k in (".github/workflows/", "dockerfile", "docker-compose", "terraform", ".toml", ".yaml", ".yml", "package.json")):
        return "CONFIG_INFRA", False, ""
    if any(k in low for k in ("test_", "_test.", ".test.", ".spec.", "/tests/", "/__tests__/")):
        return "TESTS", False, ""
    if low.endswith((".md", ".rst", ".txt")) or "/docs/" in low:
        return "DOCS", False, ""
    if any(k in low for k in ("route", "router", "controller", "handler", "endpoint", "api/", "views.py", "main.py", "cli.py", "server.")):
        return "API_ENTRYPOINT", False, ""
    return "BUSINESS_LOGIC", False, ""


def _parse_js_params(raw: str) -> list[str]:
    if not raw.strip():
        return []
    params: list[str] = []
    for part in raw.split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        name = re.split(r"[:=]", cleaned, maxsplit=1)[0].strip()
        if name:
            params.append(name)
    return params


def _extract_js_exports(lines: list[tuple[int, str]]) -> dict[str, tuple[int, list[str]]]:
    exports: dict[str, tuple[int, list[str]]] = {}
    for lineno, text in lines:
        m = JS_EXPORT_FN_RE.match(text) or JS_EXPORT_ARROW_RE.match(text)
        if m:
            exports[m.group(1)] = (lineno, _parse_js_params(m.group(2)))
    return exports


def analyze_js_ts_diff(
    fd: FileDiff,
    rel_path: str,
    *,
    old_src: str | None = None,
    new_src: str | None = None,
) -> tuple[str, list[RiskFinding]]:
    """Zero-dependency JS/TS exported function signature diff detector."""
    if old_src is not None and new_src is not None:
        old_exports = _extract_js_exports([(idx, line) for idx, line in enumerate(old_src.splitlines(), start=1)])
        new_exports = _extract_js_exports([(idx, line) for idx, line in enumerate(new_src.splitlines(), start=1)])
    else:
        old_lines = [(dl.old_lineno or 1, dl.text) for h in fd.hunks for dl in h.removed_lines]
        new_lines = [(dl.new_lineno or 1, dl.text) for h in fd.hunks for dl in h.added_lines]
        old_exports = _extract_js_exports(old_lines)
        new_exports = _extract_js_exports(new_lines)

    findings: list[RiskFinding] = []
    sigs = 0
    for name in sorted(set(old_exports) & set(new_exports)):
        _, old_params = old_exports[name]
        new_line, new_params = new_exports[name]
        if old_params != new_params:
            sigs += 1
            findings.append(
                RiskFinding(
                    "DS007",
                    "HIGH",
                    "api-signature",
                    rel_path,
                    new_line,
                    f"Exported JS/TS function signature changed: {name}",
                    f"{old_params} -> {new_params}",
                )
            )
    parts: list[str] = []
    added = sorted(set(new_exports) - set(old_exports))
    removed = sorted(set(old_exports) - set(new_exports))
    if added:
        parts.append(f"+export:{','.join(added[:4])}")
    if removed:
        parts.append(f"-export:{','.join(removed[:4])}")
    if sigs:
        parts.append(f"~sig:{sigs}")
    return " | ".join(parts), findings


def analyze_python_ast_diff(old_src: str | None, new_src: str | None, rel_path: str) -> tuple[str, list[RiskFinding], bool]:
    if old_src is None or new_src is None:
        return "", [], False
    try:
        old_tree, new_tree = ast.parse(old_src), ast.parse(new_src)
    except SyntaxError:
        return "", [], False
    if ast.dump(old_tree, include_attributes=False) == ast.dump(new_tree, include_attributes=False):
        return "AST identical (formatting/comments only)", [], True

    old_fn = {n.name: n for n in ast.walk(old_tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    new_fn = {n.name: n for n in ast.walk(new_tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    findings: list[RiskFinding] = []

    oa_cnt = sum(1 for n in ast.walk(old_tree) if isinstance(n, ast.Assert))
    na_cnt = sum(1 for n in ast.walk(new_tree) if isinstance(n, ast.Assert))
    if na_cnt < oa_cnt:
        findings.append(RiskFinding("DS001", "CRITICAL", "test-weakening", rel_path, 1, f"Python assert count dropped from {oa_cnt} to {na_cnt}", f"removed {oa_cnt - na_cnt} assert(s)"))

    def _empty_excepts(t: ast.AST) -> list[int]:
        out: list[int] = []
        for nd in ast.walk(t):
            if isinstance(nd, ast.ExceptHandler) and len(nd.body) == 1:
                b0 = nd.body[0]
                if isinstance(b0, ast.Pass) or (isinstance(b0, ast.Expr) and isinstance(b0.value, ast.Constant) and b0.value.value is Ellipsis):
                    out.append(getattr(nd, "lineno", 1))
        return out

    new_ex = _empty_excepts(new_tree)
    if len(new_ex) > len(_empty_excepts(old_tree)):
        findings.append(RiskFinding("DS002", "CRITICAL", "swallowed-error", rel_path, new_ex[0], "Introduced empty \x60except: pass\x60 handler", f"line {new_ex[0]}"))

    sigs = 0
    for name in sorted(set(old_fn) & set(new_fn)):
        if name.startswith("_"):
            continue
        oa, na = [a.arg for a in old_fn[name].args.args], [a.arg for a in new_fn[name].args.args]
        if oa != na:
            sigs += 1
            findings.append(RiskFinding("DS007", "HIGH", "api-signature", rel_path, getattr(new_fn[name], "lineno", 1), f"Public function signature changed: {name}", f"{oa} -> {na}"))

    parts = []
    if set(new_fn) - set(old_fn):
        parts.append(f"+fn:{','.join(sorted(set(new_fn) - set(old_fn))[:4])}")
    if set(old_fn) - set(new_fn):
        parts.append(f"-fn:{','.join(sorted(set(old_fn) - set(new_fn))[:4])}")
    if sigs:
        parts.append(f"~sig:{sigs}")
    return " | ".join(parts), findings, False


def _run_external_pg_analyzer(script_path: str, sql_path: Path, rel_path: str) -> list[RiskFinding]:
    sp = Path(script_path)
    if not sp.is_file() or not sql_path.is_file():
        return []
    try:
        proc = subprocess.run(
            [sys.executable, str(sp), str(sql_path), "--format", "json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    return [
        RiskFinding("DS004", str(f.get("severity", "HIGH")).upper(), "pg-migration", rel_path, int(f.get("line", 1)),
                    f"[{f.get('rule_id', 'PG')}] {f.get('remediation') or f.get('lock_level')}", str(f.get("statement", ""))[:120])
        for f in data.get("findings", [])
    ]


def analyze_file_risks(fd: FileDiff, bucket: str, config: DiffscopeConfig, *, old_src: str | None = None, new_src: str | None = None) -> tuple[list[RiskFinding], str, bool]:
    rel, findings, ast_sum, ast_noise = fd.display_path, [], "", False
    if rel.endswith(".py"):
        ast_sum, af, ast_noise = analyze_python_ast_diff(old_src, new_src, rel)
        findings.extend(af)
    elif rel.lower().endswith(JS_TS_EXTS):
        ast_sum, js_findings = analyze_js_ts_diff(fd, rel, old_src=old_src, new_src=new_src)
        findings.extend(js_findings)
    if rel.endswith(".sql") and config.pg_analyzer_script:
        script = Path(config.pg_analyzer_script)
        if not script.is_absolute():
            script = config.workspace_root / script
        findings.extend(_run_external_pg_analyzer(str(script), config.workspace_root / rel, rel))

    rem_a, add_a = 0, 0
    for h in fd.hunks:
        added_joined = "\n".join(l.text for l in h.added_lines)
        for dl in h.removed_lines:
            ln = dl.old_lineno or 1
            if ASSERT_RE.search(dl.text):
                rem_a += 1
            if AUTH_MARKER_RE.search(dl.text) and not AUTH_MARKER_RE.search(added_joined):
                findings.append(RiskFinding("DS003", "CRITICAL", "auth-removal", rel, ln, "Authentication or permission guard removed", dl.text.strip()[:120]))
        for dl in h.added_lines:
            ln, txt = dl.new_lineno or 1, dl.text
            if ASSERT_RE.search(txt):
                add_a += 1
            if SKIP_TEST_RE.search(txt):
                findings.append(RiskFinding("DS001", "CRITICAL", "test-weakening", rel, ln, "Test skip directive introduced", txt.strip()[:120]))
            if SWALLOWED_ERR_RE.search(txt):
                findings.append(RiskFinding("DS002", "CRITICAL", "swallowed-error", rel, ln, "Swallowed exception / empty catch block introduced", txt.strip()[:120]))
            if AUTH_BYPASS_RE.search(txt):
                findings.append(RiskFinding("DS003", "CRITICAL", "auth-bypass", rel, ln, "Security bypass or wildcard CORS introduced", txt.strip()[:120]))
            if SECRET_RE.search(txt):
                findings.append(RiskFinding("DS005", "CRITICAL", "secret-leak", rel, ln, "High-confidence credential or private key added", "[REDACTED]"))
            if DANGEROUS_SINK_RE.search(txt):
                findings.append(RiskFinding("DS006", "HIGH", "dangerous-sink", rel, ln, "Dangerous dynamic execution or XSS sink introduced", txt.strip()[:120]))
            if DEBUG_BYPASS_RE.search(txt):
                findings.append(RiskFinding("DS009", "MEDIUM", "debug-bypass", rel, ln, "Insecure debug or TLS-disable flag introduced", txt.strip()[:120]))
            if bucket != "DOCS":
                if SQLI_RE.search(txt):
                    findings.append(RiskFinding("DS011", "HIGH", "sql-injection", rel, ln, "String-interpolated SQL query introduced", txt.strip()[:120]))
                if IAC_EXPOSURE_RE.search(txt):
                    findings.append(RiskFinding("DS012", "HIGH", "iac-exposure", rel, ln, "Public cloud or privileged container exposure introduced", txt.strip()[:120]))
                if AI_PLACEHOLDER_RE.search(txt):
                    findings.append(RiskFinding("DS013", "MEDIUM", "ai-placeholder", rel, ln, "Unfinished AI placeholder or NotImplementedError stub introduced", txt.strip()[:120]))
                if WEAK_CRYPTO_RE.search(txt):
                    findings.append(RiskFinding("DS014", "HIGH", "crypto-weakness", rel, ln, "Weak cryptographic hash, cipher mode, or legacy TLS protocol introduced", txt.strip()[:120]))
            if rel.endswith(".sql"):
                for pat, msg in SQL_LOCK_RULES:
                    if pat.search(txt):
                        findings.append(RiskFinding("DS004", "CRITICAL", "pg-migration", rel, ln, msg, txt.strip()[:120]))

    if rem_a > add_a and not any(f.rule_id == "DS001" for f in findings):
        findings.append(RiskFinding("DS001", "CRITICAL", "test-weakening", rel, 1, f"Net assertion loss (-{rem_a} removed vs +{add_a} added)", f"delta={add_a - rem_a}"))
    if bucket == "CONFIG_INFRA" and (".github/workflows/" in rel or rel.endswith(("package.json", "pyproject.toml", "Cargo.toml"))):
        findings.append(RiskFinding("DS008", "HIGH", "supply-chain-ci", rel, 1, "CI workflow or dependency manifest modified", rel))
    if (fd.additions + fd.deletions) >= 350 and bucket not in ("NOISE", "DOCS"):
        findings.append(RiskFinding("DS010", "MEDIUM", "high-churn", rel, 1, f"Large high-churn diff (+{fd.additions}/-{fd.deletions} lines)", rel))

    disabled, seen, clean = set(config.disabled_rules), set(), []
    for f in findings:
        k = (f.rule_id, f.line, f.message)
        if f.rule_id not in disabled and k not in seen:
            seen.add(k)
            clean.append(f)
    return clean, ast_sum, ast_noise
