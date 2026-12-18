"""Risk-first PR review planner, scoring engine, and Text / Markdown / SARIF 2.1.0 formatters."""
from __future__ import annotations

import json

from diffscope import __version__
from diffscope.analyzers import analyze_file_risks, classify_file_bucket
from diffscope.config import DiffscopeConfig
from diffscope.models import (
    BUCKET_ORDER, FileDiff, FileReview, ReviewPlan, RiskFinding, SEVERITY_RANK, SEVERITY_WEIGHT,
)


def build_review_plan(
    file_diffs: list[FileDiff],
    config: DiffscopeConfig,
    *,
    source_label: str = "git diff",
    file_contents: dict[str, tuple[str | None, str | None]] | None = None,
) -> ReviewPlan:
    contents = file_contents or {}
    reviews, all_findings = [], []
    for fd in file_diffs:
        bucket, is_noise, reason = classify_file_bucket(fd, config)
        old_s, new_s = contents.get(fd.display_path, (None, None))
        if is_noise:
            findings, ast_sum = [], ""
        else:
            findings, ast_sum, ast_noise = analyze_file_risks(fd, bucket, config, old_src=old_s, new_src=new_s)
            if ast_noise and not findings and config.collapse_noise:
                bucket, is_noise, reason = "NOISE", True, "AST-equivalent Python formatting change"
        score = min(100, sum(SEVERITY_WEIGHT.get(f.severity, 5) for f in findings))
        if not is_noise and bucket in ("SECURITY_AUTH", "DATABASE_MIGRATION") and score < 15:
            score += 15
        all_findings.extend(findings)
        reviews.append(FileReview(fd, bucket, is_noise, reason, score, tuple(findings), ast_sum))

    reviews.sort(key=lambda r: (r.is_noise, -r.risk_score, BUCKET_ORDER.get(r.bucket, 9), r.file_diff.display_path))
    all_findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.file_path, f.line))
    highest = all_findings[0].severity if all_findings else "NONE"
    noise_cnt = sum(1 for r in reviews if r.is_noise)
    return ReviewPlan(
        source_label=source_label, total_files=len(reviews), meaningful_files=len(reviews) - noise_cnt,
        noise_files=noise_cnt, total_additions=sum(r.file_diff.additions for r in reviews),
        total_deletions=sum(r.file_diff.deletions for r in reviews),
        overall_risk_score=min(100, sum(r.risk_score for r in reviews if not r.is_noise)),
        highest_severity=highest, reviews=tuple(reviews), findings=tuple(all_findings),
    )


def should_fail_ci(plan: ReviewPlan, fail_on: str) -> bool:
    if fail_on == "never" or plan.highest_severity == "NONE":
        return False
    return SEVERITY_RANK.get(plan.highest_severity, 0) >= SEVERITY_RANK.get(fail_on.upper(), 4)


def render_text_report(plan: ReviewPlan, *, show_noise: bool = False) -> str:
    lines = [
        f"diffscope v{__version__} | Source: {plan.source_label}",
        f"Summary: {plan.meaningful_files} meaningful, {plan.noise_files} noise hidden | +{plan.total_additions}/-{plan.total_deletions} | Risk: {plan.overall_risk_score}/100 ({plan.highest_severity})",
        "-" * 96,
    ]
    if plan.findings:
        lines.append("TOP RISK FINDINGS:")
        for f in plan.findings[:20]:
            lines.append(f"  [{f.severity:8s}] {f.rule_id}  {f.file_path}:{f.line} — {f.message}")
        lines.append("-" * 96)
    lines.append("RISK-FIRST READING ORDER:")
    for idx, r in enumerate(plan.reviews, start=1):
        if r.is_noise and not show_noise:
            continue
        extra = f" ({r.noise_reason})" if r.is_noise else (f" [{r.ast_summary}]" if r.ast_summary else "")
        lines.append(f"  {idx:2d}. [score:{r.risk_score:3d}] [{r.bucket:18s}] {r.file_diff.status} {r.file_diff.display_path} (+{r.file_diff.additions}/-{r.file_diff.deletions}){extra}")
    if plan.noise_files and not show_noise:
        lines.append(f"  ... ({plan.noise_files} mechanical noise file(s) collapsed; pass --show-noise to expand)")
    return "\n".join(lines)


def render_markdown_report(plan: ReviewPlan) -> str:
    lines = [
        f"## diffscope Risk-First Review — \x60{plan.source_label}\x60", "",
        f"- **Risk Score:** \x60{plan.overall_risk_score}/100\x60 (Highest: **{plan.highest_severity}**)",
        f"- **Scope:** **{plan.meaningful_files}** meaningful · **{plan.noise_files}** noise collapsed · \x60+{plan.total_additions}/-{plan.total_deletions}\x60", "",
    ]
    if plan.findings:
        lines.extend(["### Flagged Risks", "| Severity | Rule | Location | Finding |", "| :--- | :--- | :--- | :--- |"])
        for f in plan.findings:
            lines.append(f"| **{f.severity}** | \x60{f.rule_id}\x60 | \x60{f.file_path}:{f.line}\x60 | {f.message} |")
        lines.append("")
    lines.extend(["### Recommended Reading Order", "| # | Risk | Bucket | File | Diff |", "| :---: | :---: | :--- | :--- | :--- |"])
    for idx, r in enumerate([x for x in plan.reviews if not x.is_noise], start=1):
        lines.append(f"| {idx} | {r.risk_score} | \x60{r.bucket}\x60 | \x60{r.file_diff.display_path}\x60 | \x60+{r.file_diff.additions}/-{r.file_diff.deletions}\x60 |")
    return "\n".join(lines) + "\n"


def render_sarif(plan: ReviewPlan) -> str:
    lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    results = [
        {"ruleId": f.rule_id, "level": lvl.get(f.severity, "warning"), "message": {"text": f"{f.message} ({f.evidence})"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file_path}, "region": {"startLine": max(1, f.line)}}}]}
        for f in plan.findings
    ]
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "diffscope", "version": __version__}}, "results": results}]}, indent=2)
