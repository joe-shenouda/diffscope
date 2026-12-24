"""Line-shift-resilient baseline fingerprinting and suppression for diffscope."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Iterable

from diffscope.models import RiskFinding

BASELINE_SCHEMA_VERSION = 1
_LINE_NUM_RE = re.compile(r"\bline\s+\d+\b", re.IGNORECASE)
_WS_RE = re.compile(r"\s+")


def finding_fingerprint(finding: RiskFinding) -> str:
    """Compute a stable, line-shift-resilient SHA-256 fingerprint for a finding."""
    norm_evidence = _WS_RE.sub(" ", _LINE_NUM_RE.sub("line", finding.evidence.strip()))
    norm_path = finding.file_path.replace("\\", "/")
    payload = f"{finding.rule_id}|{norm_path}|{finding.category}|{norm_evidence}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def load_baseline(path: Path) -> set[str]:
    """Load and strictly validate a baseline JSON file, returning its fingerprint set."""
    if not path.is_file():
        raise ValueError(f"baseline file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid baseline JSON in {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"invalid baseline schema in {path}: expected JSON object")
    if data.get("version") != BASELINE_SCHEMA_VERSION:
        raise ValueError(
            f"unsupported baseline version in {path}: expected {BASELINE_SCHEMA_VERSION}"
        )

    fingerprints: set[str] = set()
    entries = data.get("entries")
    raw_fps = data.get("fingerprints")

    if entries is not None:
        if not isinstance(entries, list):
            raise ValueError(f"invalid baseline schema in {path}: 'entries' must be a list")
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict) or not isinstance(entry.get("fingerprint"), str) or not entry["fingerprint"].strip():
                raise ValueError(f"invalid baseline entry at index {idx} in {path}")
            fingerprints.add(entry["fingerprint"].strip())
    elif raw_fps is not None:
        if not isinstance(raw_fps, list) or not all(isinstance(x, str) and x.strip() for x in raw_fps):
            raise ValueError(f"invalid baseline schema in {path}: 'fingerprints' must be a list of strings")
        fingerprints.update(x.strip() for x in raw_fps)
    else:
        raise ValueError(f"invalid baseline schema in {path}: missing 'entries' or 'fingerprints'")

    return fingerprints


def write_baseline(path: Path, findings: Iterable[RiskFinding]) -> int:
    """Write deduplicated finding fingerprints to a baseline JSON file."""
    by_fp: dict[str, RiskFinding] = {}
    for finding in findings:
        fp = finding_fingerprint(finding)
        by_fp.setdefault(fp, finding)

    entries = [
        {
            "fingerprint": fp,
            "rule_id": f.rule_id,
            "severity": f.severity,
            "category": f.category,
            "file_path": f.file_path.replace("\\", "/"),
            "message": f.message,
        }
        for fp, f in sorted(by_fp.items(), key=lambda item: (item[1].file_path, item[1].rule_id, item[0]))
    ]
    payload = {
        "version": BASELINE_SCHEMA_VERSION,
        "entries": entries,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return len(entries)


def filter_findings_by_baseline(
    findings: Iterable[RiskFinding],
    baseline_fingerprints: set[str] | None,
) -> tuple[list[RiskFinding], list[RiskFinding]]:
    """Split findings into (active, suppressed) using baseline fingerprints."""
    if not baseline_fingerprints:
        return list(findings), []
    active: list[RiskFinding] = []
    suppressed: list[RiskFinding] = []
    for finding in findings:
        if finding_fingerprint(finding) in baseline_fingerprints:
            suppressed.append(finding)
        else:
            active.append(finding)
    return active, suppressed
