"""Typed immutable data models for parsed diffs, risk findings, and review plans."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_WEIGHT = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 10, "LOW": 2}
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
BUCKET_ORDER = {
    "SECURITY_AUTH": 1, "DATABASE_MIGRATION": 2, "API_ENTRYPOINT": 3,
    "BUSINESS_LOGIC": 4, "CONFIG_INFRA": 5, "TESTS": 6, "DOCS": 7, "NOISE": 8,
}


@dataclass(frozen=True)
class DiffLine:
    kind: str  # "+" | "-" | " "
    text: str
    old_lineno: int | None
    new_lineno: int | None


@dataclass(frozen=True)
class Hunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str
    lines: tuple[DiffLine, ...]

    @property
    def added_lines(self) -> list[DiffLine]:
        return [l for l in self.lines if l.kind == "+"]

    @property
    def removed_lines(self) -> list[DiffLine]:
        return [l for l in self.lines if l.kind == "-"]


@dataclass(frozen=True)
class FileDiff:
    old_path: str
    new_path: str
    status: str  # "M" | "A" | "D" | "R"
    is_binary: bool = False
    similarity_pct: int = 0
    hunks: tuple[Hunk, ...] = ()

    @property
    def display_path(self) -> str:
        return self.new_path if self.new_path != "/dev/null" else self.old_path

    @property
    def additions(self) -> int:
        return sum(len(h.added_lines) for h in self.hunks)

    @property
    def deletions(self) -> int:
        return sum(len(h.removed_lines) for h in self.hunks)


@dataclass(frozen=True)
class RiskFinding:
    rule_id: str
    severity: str
    category: str
    file_path: str
    line: int
    message: str
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FileReview:
    file_diff: FileDiff
    bucket: str
    is_noise: bool
    noise_reason: str
    risk_score: int
    findings: tuple[RiskFinding, ...]
    ast_summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.file_diff.display_path, "status": self.file_diff.status,
            "additions": self.file_diff.additions, "deletions": self.file_diff.deletions,
            "bucket": self.bucket, "is_noise": self.is_noise, "noise_reason": self.noise_reason,
            "risk_score": self.risk_score, "ast_summary": self.ast_summary,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class ReviewPlan:
    source_label: str
    total_files: int
    meaningful_files: int
    noise_files: int
    total_additions: int
    total_deletions: int
    overall_risk_score: int
    highest_severity: str
    reviews: tuple[FileReview, ...]
    findings: tuple[RiskFinding, ...]
    suppressed_findings: tuple[RiskFinding, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_label": self.source_label, "total_files": self.total_files,
            "meaningful_files": self.meaningful_files, "noise_files": self.noise_files,
            "total_additions": self.total_additions, "total_deletions": self.total_deletions,
            "overall_risk_score": self.overall_risk_score, "highest_severity": self.highest_severity,
            "suppressed_count": len(self.suppressed_findings),
            "findings": [f.to_dict() for f in self.findings],
            "files": [r.to_dict() for r in self.reviews],
        }
