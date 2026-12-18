## What does this PR change?

<!-- One or two sentences: what changed and why? -->

## Checklist

- [ ] No third-party runtime dependency added (dependencies = [] in pyproject.toml)
- [ ] No outbound network calls added (zero-network gate passes)
- [ ] HTML escaping preserved in src/diffscope/web_ui.py (127.0.0.1 bind only)
- [ ] New DS0xx rules include detection + non-regression tests; DS005 evidence stays [REDACTED]
- [ ] Full test suite passes locally: python -m unittest discover -s tests -v
- [ ] README / SECURITY.md / CHANGELOG.md updated where relevant
