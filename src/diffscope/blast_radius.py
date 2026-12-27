"""Blast-radius analytics, hotspot ranking, review-effort estimation, and reviewer checklist engine."""
from __future__ import annotations

from typing import Any

from diffscope.models import BUCKET_ORDER, ReviewPlan

BUCKET_BLAST_WEIGHT: dict[str, float] = {
    "SECURITY_AUTH": 1.8,
    "DATABASE_MIGRATION": 1.7,
    "CONFIG_INFRA": 1.4,
    "API_ENTRYPOINT": 1.3,
    "BUSINESS_LOGIC": 1.0,
    "TESTS": 0.7,
    "DOCS": 0.2,
    "NOISE": 0.0,
}

_CHECKLIST_BY_RULE: dict[str, tuple[str, str]] = {
    "DS001": ("Testing", "Confirm no test assertions were weakened or skipped to make CI pass."),
    "DS002": ("Reliability", "Verify every error path logs, handles, or propagates failures instead of silently swallowing them."),
    "DS003": ("Security / Auth", "Verify authentication decorators, permission checks, TLS verification, and CORS origins remain enforced."),
    "DS004": ("Database / Migrations", "Verify PostgreSQL DDL uses online lock-safe patterns (CONCURRENTLY / NOT VALID) and has a rollback plan."),
    "DS005": ("Secrets", "Confirm hardcoded credentials/keys are removed from history and rotated immediately."),
    "DS006": ("AppSec", "Verify dynamic execution/XSS/deserialization sinks are replaced with safe parameterized APIs."),
    "DS007": ("API Compatibility", "Verify all callers and downstream clients handle the changed public/exported function signature."),
    "DS008": ("Supply Chain & CI", "Audit workflow permissions, pinned action SHAs, and dependency manifest updates."),
    "DS009": ("Production Config", "Ensure DEBUG mode, sslmode=disable, and --no-verify cannot reach production."),
    "DS010": ("Maintainability", "Audit high-churn files for unintended AI-sprawl edits or unrelated refactors."),
    "DS011": ("SQL Injection", "Confirm all SQL queries use bound parameters rather than string interpolation."),
    "DS012": ("Cloud / IaC Exposure", "Verify security groups, container privileges, and storage ACLs follow least privilege."),
    "DS013": ("Completeness", "Confirm no unfinished AI placeholder stubs or NotImplementedError blocks remain."),
    "DS014": ("Cryptography", "Replace MD5/SHA1/ECB/weak RNG with SHA-256+, AES-GCM, and CSPRNG primitives."),
}


def _file_blast_score(risk_score: int, bucket: str, churn: int, is_noise: bool) -> int:
    if is_noise:
        return 0
    weight = BUCKET_BLAST_WEIGHT.get(bucket, 1.0)
    churn_bonus = min(20, churn // 25)
    raw = int(round(risk_score * weight + churn_bonus * weight))
    return min(100, max(0, raw))


def _tier_from_score(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 45:
        return "HIGH"
    if score >= 20:
        return "MODERATE"
    return "LOW"


def _merge_verdict(plan: ReviewPlan, blast_score: int) -> tuple[str, str]:
    crit_count = sum(1 for f in plan.findings if f.severity == "CRITICAL")
    high_count = sum(1 for f in plan.findings if f.severity == "HIGH")
    if crit_count > 0:
        return "BLOCK", f"{crit_count} CRITICAL finding(s) must be resolved before merging."
    if high_count > 0 or blast_score >= 60:
        return "CHANGES_REQUESTED", f"{high_count} HIGH finding(s) and blast score {blast_score}/100 require remediation or explicit sign-off."
    if plan.findings or blast_score >= 25:
        return "REVIEW_CAREFULLY", f"Moderate blast radius ({blast_score}/100); complete the focused reviewer checklist."
    return "SAFE_TO_MERGE", "No active risk findings and low blast radius."


def compute_blast_radius(plan: ReviewPlan) -> dict[str, Any]:
    """Compute PR-wide blast-radius score, hotspots, bucket heatmap, review time saved, and checklist."""
    meaningful = [r for r in plan.reviews if not r.is_noise]
    hotspots: list[dict[str, Any]] = []
    bucket_acc: dict[str, dict[str, Any]] = {}

    for r in plan.reviews:
        fd = r.file_diff
        churn = fd.additions + fd.deletions
        bscore = _file_blast_score(r.risk_score, r.bucket, churn, r.is_noise)
        if not r.is_noise:
            hotspots.append({
                "path": fd.display_path,
                "bucket": r.bucket,
                "blast_score": bscore,
                "risk_score": r.risk_score,
                "churn": churn,
                "finding_count": len(r.findings),
                "top_rule": r.findings[0].rule_id if r.findings else "",
            })
        entry = bucket_acc.setdefault(
            r.bucket,
            {
                "bucket": r.bucket,
                "file_count": 0,
                "additions": 0,
                "deletions": 0,
                "max_risk": 0,
                "finding_count": 0,
                "blast_weight": BUCKET_BLAST_WEIGHT.get(r.bucket, 1.0),
            },
        )
        entry["file_count"] += 1
        entry["additions"] += fd.additions
        entry["deletions"] += fd.deletions
        entry["max_risk"] = max(entry["max_risk"], r.risk_score)
        entry["finding_count"] += len(r.findings)

    hotspots.sort(key=lambda h: (-h["blast_score"], -h["risk_score"], h["path"]))
    heatmap = sorted(bucket_acc.values(), key=lambda b: BUCKET_ORDER.get(b["bucket"], 99))

    # Blast score combines highest hotspot blast + breadth across high-weight buckets.
    top_blast = hotspots[0]["blast_score"] if hotspots else 0
    high_impact_buckets = sum(
        1 for b in heatmap
        if b["bucket"] in ("SECURITY_AUTH", "DATABASE_MIGRATION", "CONFIG_INFRA", "API_ENTRYPOINT")
    )
    breadth_bonus = max(0, (high_impact_buckets - 1) * 8)
    overall_blast = min(100, top_blast + breadth_bonus) if meaningful else 0
    blast_tier = _tier_from_score(overall_blast)
    verdict, verdict_reason = _merge_verdict(plan, overall_blast)

    # Estimate review effort: ~18 lines/min for meaningful code + 2 min per finding,
    # vs raw diff where reviewers wade through collapsed noise lines at ~45 lines/min.
    meaningful_lines = sum(r.file_diff.additions + r.file_diff.deletions for r in meaningful)
    noise_lines = sum(r.file_diff.additions + r.file_diff.deletions for r in plan.reviews if r.is_noise)
    focused_min = max(1, round(meaningful_lines / 18.0 + len(plan.findings) * 2.0)) if meaningful else 0
    raw_min = max(focused_min, round(focused_min + noise_lines / 45.0 + plan.noise_files * 0.75)) if plan.total_files else 0
    saved_min = max(0, raw_min - focused_min)
    total_lines = meaningful_lines + noise_lines
    noise_reduction_pct = round((noise_lines / total_lines) * 100, 1) if total_lines else (
        round((plan.noise_files / plan.total_files) * 100, 1) if plan.total_files else 0.0
    )

    checklist: list[dict[str, str]] = []
    seen_rules: set[str] = set()
    for f in plan.findings:
        if f.rule_id in seen_rules:
            continue
        seen_rules.add(f.rule_id)
        area, item = _CHECKLIST_BY_RULE.get(f.rule_id, ("General", f"Review {f.rule_id} finding in {f.file_path}."))
        checklist.append({"area": area, "rule_id": f.rule_id, "severity": f.severity, "item": item})

    touched_buckets = {r.bucket for r in meaningful}
    if "SECURITY_AUTH" in touched_buckets and "DS003" not in seen_rules:
        checklist.append({
            "area": "Security / Auth",
            "rule_id": "BUCKET",
            "severity": "HIGH",
            "item": "Review auth/RBAC/session code paths for unintended privilege widening.",
        })
    if "DATABASE_MIGRATION" in touched_buckets and "DS004" not in seen_rules:
        checklist.append({
            "area": "Database / Migrations",
            "rule_id": "BUCKET",
            "severity": "HIGH",
            "item": "Confirm migration is backward-compatible with currently running application replicas.",
        })
    if not checklist and meaningful:
        checklist.append({
            "area": "General",
            "rule_id": "CLEAN",
            "severity": "LOW",
            "item": "Spot-check business logic and confirm unit tests cover the changed paths.",
        })

    return {
        "blast_radius_score": overall_blast,
        "blast_radius_tier": blast_tier,
        "merge_verdict": verdict,
        "verdict_reason": verdict_reason,
        "estimated_review_minutes": focused_min,
        "raw_review_minutes": raw_min,
        "minutes_saved": saved_min,
        "noise_reduction_pct": noise_reduction_pct,
        "hotspots": hotspots[:10],
        "bucket_heatmap": heatmap,
        "reviewer_checklist": checklist,
    }
