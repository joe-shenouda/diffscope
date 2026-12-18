"""Strict unified Git diff parser supporting renames, binary files, and exact line numbers."""
from __future__ import annotations

import re

from diffscope.models import DiffLine, FileDiff, Hunk

DIFF_GIT_RE = re.compile(r"^diff --git a/(.*?) b/(.*)$")
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
SIM_RE = re.compile(r"^similarity index (\d+)%$")


def _clean_path(raw: str) -> str:
    p = raw.strip().strip('"')
    return p[2:] if p.startswith(("a/", "b/")) else p


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    files: list[FileDiff] = []
    lines = diff_text.splitlines()
    i, n = 0, len(lines)

    while i < n:
        m = DIFF_GIT_RE.match(lines[i])
        if not m:
            i += 1
            continue
        old_path, new_path = m.group(1), m.group(2)
        status, is_binary, sim_pct, hunks = "M", False, 0, []
        i += 1

        while i < n and not lines[i].startswith("diff --git "):
            cur = lines[i]
            if cur.startswith("new file mode"):
                status = "A"
                old_path = "/dev/null"
            elif cur.startswith("deleted file mode"):
                status = "D"
                new_path = "/dev/null"
            elif cur.startswith("rename from "):
                status = "R"
                old_path = cur[12:].strip()
            elif cur.startswith("rename to "):
                status = "R"
                new_path = cur[10:].strip()
            elif cur.startswith("Binary files ") or cur == "GIT binary patch":
                is_binary = True
            elif cur.startswith("--- "):
                old_path = _clean_path(cur[4:])
            elif cur.startswith("+++ "):
                new_path = _clean_path(cur[4:])
            else:
                ms = SIM_RE.match(cur)
                if ms:
                    sim_pct = int(ms.group(1))
                mh = HUNK_RE.match(cur)
                if mh:
                    os_, oc = int(mh.group(1)), int(mh.group(2)) if mh.group(2) is not None else 1
                    ns_, nc = int(mh.group(3)), int(mh.group(4)) if mh.group(4) is not None else 1
                    hdr = mh.group(5).strip()
                    i += 1
                    o_ln, n_ln, h_lines = os_, ns_, []
                    while i < n and not lines[i].startswith(("diff --git ", "@@ ")):
                        hl = lines[i]
                        if hl.startswith("\\ No newline"):
                            i += 1
                            continue
                        if hl.startswith("+"):
                            h_lines.append(DiffLine("+", hl[1:], None, n_ln))
                            n_ln += 1
                        elif hl.startswith("-"):
                            h_lines.append(DiffLine("-", hl[1:], o_ln, None))
                            o_ln += 1
                        elif hl.startswith(" "):
                            h_lines.append(DiffLine(" ", hl[1:], o_ln, n_ln))
                            o_ln += 1
                            n_ln += 1
                        else:
                            break
                        i += 1
                    hunks.append(Hunk(os_, oc, ns_, nc, hdr, tuple(h_lines)))
                    continue
            i += 1

        files.append(FileDiff(old_path, new_path, status, is_binary, sim_pct, tuple(hunks)))
    return files
