"""Risk-first PR review planner, scoring engine, and Text / Markdown / Review-Comments / SARIF 2.1.0 formatters."""
from __future__ import annotations

import json

from diffscope import __version__
from diffscope.analyzers import analyze_file_risks, classify_file_bucket
from diffscope.baseline import filter_findings_by_baseline
from diffscope.blast_radius import compute_blast_radius
from diffscope.config import DiffscopeConfig
from diffscope.models import (
    BUCKET_ORDER, FileDiff, FileReview, ReviewPlan, RiskFinding, SEVERITY_RANK, SEVERITY_WEIGHT,
)

RULE_CATALOG: tuple[dict[str, str], ...] = (
    {"rule_id": "DS001", "severity": "CRITICAL", "category": "test-weakening", "remediation": "Restore removed assertions or remove skip directives before merging."},
    {"rule_id": "DS002", "severity": "CRITICAL", "category": "swallowed-error", "remediation": "Log, handle explicitly, or re-raise the exception instead of swallowing it silently."},
    {"rule_id": "DS003", "severity": "CRITICAL", "category": "auth-bypass", "remediation": "Restore authentication/authorization guards, enforce TLS verification, and restrict CORS origins."},
    {"rule_id": "DS004", "severity": "CRITICAL", "category": "pg-migration", "remediation": "Use online DDL patterns (CREATE INDEX CONCURRENTLY, NOT VALID constraints, expand-and-contract)."},
    {"rule_id": "DS005", "severity": "CRITICAL", "category": "secret-leak", "remediation": "Remove the hardcoded credential/key, load it via environment or secret manager, and rotate it."},
    {"rule_id": "DS006", "severity": "HIGH", "category": "dangerous-sink", "remediation": "Avoid eval/exec/shell=True/innerHTML/unsafe YAML or pickle deserialization; use safe parameterized APIs."},
    {"rule_id": "DS007", "severity": "HIGH", "category": "api-signature", "remediation": "Verify all callers and downstream consumers are updated or preserve backward-compatible defaults."},
    {"rule_id": "DS008", "severity": "HIGH", "category": "supply-chain-ci", "remediation": "Pin workflow actions/dependencies and review manifest/workflow permission changes carefully."},
    {"rule_id": "DS009", "severity": "MEDIUM", "category": "debug-bypass", "remediation": "Disable DEBUG flags, require TLS (sslmode=require), and avoid --no-verify in production paths."},
    {"rule_id": "DS010", "severity": "MEDIUM", "category": "high-churn", "remediation": "Consider splitting large rewrites into smaller, reviewable commits with focused test coverage."},
    {"rule_id": "DS011", "severity": "HIGH", "category": "sql-injection", "remediation": "Use parameterized SQL queries / bound placeholders instead of string interpolation or concatenation."},
    {"rule_id": "DS012", "severity": "HIGH", "category": "iac-exposure", "remediation": "Restrict CIDR blocks, disable privileged/hostNetwork container flags, and enforce private storage ACLs."},
    {"rule_id": "DS013", "severity": "MEDIUM", "category": "ai-placeholder", "remediation": "Replace unfinished AI-generated stubs, omitted-code comments, or NotImplementedError placeholders before merging."},
    {"rule_id": "DS014", "severity": "HIGH", "category": "crypto-weakness", "remediation": "Use SHA-256/SHA-3, authenticated encryption (AES-GCM), and TLS 1.2+ instead of MD5/SHA1/ECB/legacy SSL."},
)
REMEDIATION_HINTS: dict[str, str] = {r["rule_id"]: r["remediation"] for r in RULE_CATALOG}


def build_review_plan(
    file_diffs: list[FileDiff],
    config: DiffscopeConfig,
    *,
    source_label: str = "git diff",
    file_contents: dict[str, tuple[str | None, str | None]] | None = None,
    baseline_fingerprints: set[str] | None = None,
) -> ReviewPlan:
    contents = file_contents or {}
    reviews, all_findings, all_suppressed = [], [], []
    for fd in file_diffs:
        bucket, is_noise, reason = classify_file_bucket(fd, config)
        old_s, new_s = contents.get(fd.display_path, (None, None))
        if is_noise:
            findings, suppressed, ast_sum = [], [], ""
        else:
            raw_findings, ast_sum, ast_noise = analyze_file_risks(fd, bucket, config, old_src=old_s, new_src=new_s)
            if ast_noise and not raw_findings and config.collapse_noise:
                bucket, is_noise, reason = "NOISE", True, "AST-equivalent Python formatting change"
            findings, suppressed = filter_findings_by_baseline(raw_findings, baseline_fingerprints)
        score = min(100, sum(SEVERITY_WEIGHT.get(f.severity, 5) for f in findings))
        if not is_noise and bucket in ("SECURITY_AUTH", "DATABASE_MIGRATION") and score < 15:
            score += 15
        all_findings.extend(findings)
        all_suppressed.extend(suppressed)
        reviews.append(FileReview(fd, bucket, is_noise, reason, score, tuple(findings), ast_sum))

    reviews.sort(key=lambda r: (r.is_noise, -r.risk_score, BUCKET_ORDER.get(r.bucket, 9), r.file_diff.display_path))
    all_findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.file_path, f.line))
    all_suppressed.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.file_path, f.line))
    highest = all_findings[0].severity if all_findings else "NONE"
    noise_cnt = sum(1 for r in reviews if r.is_noise)
    return ReviewPlan(
        source_label=source_label, total_files=len(reviews), meaningful_files=len(reviews) - noise_cnt,
        noise_files=noise_cnt, total_additions=sum(r.file_diff.additions for r in reviews),
        total_deletions=sum(r.file_diff.deletions for r in reviews),
        overall_risk_score=min(100, sum(r.risk_score for r in reviews if not r.is_noise)),
        highest_severity=highest, reviews=tuple(reviews), findings=tuple(all_findings),
        suppressed_findings=tuple(all_suppressed),
    )


def should_fail_ci(plan: ReviewPlan, fail_on: str) -> bool:
    if fail_on == "never" or plan.highest_severity == "NONE":
        return False
    return SEVERITY_RANK.get(plan.highest_severity, 0) >= SEVERITY_RANK.get(fail_on.upper(), 4)


def render_text_report(plan: ReviewPlan, *, show_noise: bool = False, show_baseline: bool = False) -> str:
    blast = compute_blast_radius(plan)
    sup_note = f" | {len(plan.suppressed_findings)} baseline-suppressed" if plan.suppressed_findings else ""
    lines = [
        f"diffscope v{__version__} | Source: {plan.source_label}",
        f"Summary: {plan.meaningful_files} meaningful, {plan.noise_files} noise hidden{sup_note} | +{plan.total_additions}/-{plan.total_deletions} | Risk: {plan.overall_risk_score}/100 ({plan.highest_severity})",
        f"Blast Radius: {blast['blast_radius_score']}/100 ({blast['blast_radius_tier']}) | Verdict: {blast['merge_verdict']} | Focused Review: ~{blast['estimated_review_minutes']}m (saved ~{blast['minutes_saved']}m)",
        "-" * 96,
    ]
    if plan.findings:
        lines.append("TOP RISK FINDINGS:")
        for f in plan.findings[:20]:
            lines.append(f"  [{f.severity:8s}] {f.rule_id}  {f.file_path}:{f.line} — {f.message}")
        lines.append("-" * 96)
    if show_baseline and plan.suppressed_findings:
        lines.append("BASELINE-SUPPRESSED FINDINGS:")
        for f in plan.suppressed_findings:
            lines.append(f"  [SUPPRESS] {f.rule_id}  {f.file_path}:{f.line} — {f.message}")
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


def render_markdown_report(plan: ReviewPlan, *, show_baseline: bool = False) -> str:
    blast = compute_blast_radius(plan)
    sup_txt = f" · **{len(plan.suppressed_findings)}** baseline-suppressed" if plan.suppressed_findings else ""
    lines = [
        f"## diffscope Risk-First Review — \x60{plan.source_label}\x60", "",
        f"- **Risk Score:** \x60{plan.overall_risk_score}/100\x60 (Highest: **{plan.highest_severity}**) · **Verdict:** \x60{blast['merge_verdict']}\x60",
        f"- **Blast Radius:** \x60{blast['blast_radius_score']}/100\x60 (**{blast['blast_radius_tier']}**) · **Est. Focused Review:** ~{blast['estimated_review_minutes']} min (saved ~{blast['minutes_saved']} min via {blast['noise_reduction_pct']}% noise collapse)",
        f"- **Scope:** **{plan.meaningful_files}** meaningful · **{plan.noise_files}** noise collapsed{sup_txt} · \x60+{plan.total_additions}/-{plan.total_deletions}\x60", "",
    ]
    if plan.findings:
        lines.extend(["### Flagged Risks", "| Severity | Rule | Location | Finding |", "| :--- | :--- | :--- | :--- |"])
        for f in plan.findings:
            lines.append(f"| **{f.severity}** | \x60{f.rule_id}\x60 | \x60{f.file_path}:{f.line}\x60 | {f.message} |")
        lines.append("")
    if show_baseline and plan.suppressed_findings:
        lines.extend(["### Baseline-Suppressed Findings", "| Severity | Rule | Location | Finding |", "| :--- | :--- | :--- | :--- |"])
        for f in plan.suppressed_findings:
            lines.append(f"| {f.severity} | \x60{f.rule_id}\x60 | \x60{f.file_path}:{f.line}\x60 | {f.message} |")
        lines.append("")
    lines.extend(["### Recommended Reading Order", "| # | Risk | Bucket | File | Diff |", "| :---: | :---: | :--- | :--- | :--- |"])
    for idx, r in enumerate([x for x in plan.reviews if not x.is_noise], start=1):
        lines.append(f"| {idx} | {r.risk_score} | \x60{r.bucket}\x60 | \x60{r.file_diff.display_path}\x60 | \x60+{r.file_diff.additions}/-{r.file_diff.deletions}\x60 |")
    if blast["reviewer_checklist"]:
        lines.extend(["", "### Reviewer Checklist"])
        for item in blast["reviewer_checklist"]:
            lines.append(f"- [ ] **[{item['area']}]** {item['item']}")
    return "\n".join(lines) + "\n"


def render_review_comments(plan: ReviewPlan) -> str:
    """Render grouped, line-anchored Markdown PR review comments with remediation hints."""
    if not plan.findings:
        return f"## diffscope Review Comments — \x60{plan.source_label}\x60\n\nNo active risk findings.\n"
    by_file: dict[str, list[RiskFinding]] = {}
    for r in plan.reviews:
        if r.findings:
            by_file[r.file_diff.display_path] = sorted(
                r.findings, key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.line, f.rule_id)
            )
    for f in plan.findings:
        if f.file_path not in by_file:
            by_file.setdefault(f.file_path, []).append(f)

    lines = [
        f"## diffscope Review Comments — \x60{plan.source_label}\x60",
        "",
        f"Risk score: \x60{plan.overall_risk_score}/100\x60 ({plan.highest_severity}) · {len(plan.findings)} finding(s) across {len(by_file)} file(s).",
        "",
    ]
    for path, findings in by_file.items():
        lines.append(f"### \x60{path}\x60")
        lines.append("")
        for f in findings:
            hint = REMEDIATION_HINTS.get(f.rule_id, "Review this change carefully before merging.")
            evidence = "[REDACTED]" if f.rule_id == "DS005" else f.evidence.replace("`", "'")
            lines.append(f"- **Line {max(1, f.line)} — [{f.severity}] \x60{f.rule_id}\x60 ({f.category}):** {f.message}")
            if evidence:
                lines.append(f"  - Evidence: \x60{evidence}\x60")
            lines.append(f"  - Suggested fix: {hint}")
        lines.append("")
    return "\n".join(lines)


def render_sarif(plan: ReviewPlan) -> str:
    lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules = [
        {
            "id": r["rule_id"],
            "name": r["category"],
            "shortDescription": {"text": f"{r['rule_id']} ({r['category']})"},
            "help": {"text": r["remediation"]},
            "defaultConfiguration": {"level": lvl.get(r["severity"], "warning")},
            "properties": {"tags": ["security", "pr-review", r["category"]], "severity": r["severity"]},
        }
        for r in RULE_CATALOG
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": lvl.get(f.severity, "warning"),
            "message": {"text": f"{f.message} ({f.evidence})"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file_path},
                    "region": {"startLine": max(1, f.line)},
                }
            }],
        }
        for f in plan.findings
    ]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "diffscope",
                    "version": __version__,
                    "informationUri": "https://github.com/joe-shenouda/diffscope",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }, indent=2)
