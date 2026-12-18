"""Local Git diff & GitHub PR diff acquisition helpers."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


class DiffSourceError(RuntimeError):
    pass


def _run(cmd: list[str], cwd: Path) -> str:
    proc = subprocess.run(
        cmd, cwd=str(cwd), capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=False,
    )
    if proc.returncode != 0:
        raise DiffSourceError(f"{' '.join(cmd)} failed: {proc.stderr.strip()}")
    return proc.stdout


def load_git_diff(workspace_root: Path, *, ref_range: str | None = None, staged: bool = False) -> tuple[str, str]:
    if not shutil.which("git"):
        raise DiffSourceError("git binary not found on PATH.")
    cmd = ["git", "diff", "--no-color", "--find-renames", "--unified=3"]
    if staged:
        cmd.append("--cached")
        label = "git diff --cached"
    elif ref_range:
        cmd.append(ref_range)
        label = f"git diff {ref_range}"
    else:
        label = "git diff (working tree)"
    return label, _run(cmd, workspace_root)


def load_github_pr_diff(workspace_root: Path, pr_number: int) -> tuple[str, str]:
    if not shutil.which("gh"):
        raise DiffSourceError("GitHub CLI (\x60gh\x60) not found on PATH.")
    return f"PR #{pr_number}", _run(["gh", "pr", "diff", str(pr_number)], workspace_root)


def load_file_contents_at_ref(workspace_root: Path, ref: str, rel_path: str) -> str | None:
    if not shutil.which("git"):
        return None
    proc = subprocess.run(
        ["git", "show", f"{ref}:{rel_path}"],
        cwd=str(workspace_root), capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=False,
    )
    return proc.stdout if proc.returncode == 0 else None
