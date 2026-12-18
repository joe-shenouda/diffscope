# Security Policy

diffscope is a local developer tool with a deliberately small attack surface.

## Design guarantees

1. **100% Local Analysis:** diffscope never uploads diffs or source code to any cloud LLM or external API. Parsing, AST comparison and risk scoring run in-process with the Python standard library only.
2. **Strict Loopback Web UI:** `diffscope --web` binds exclusively to `127.0.0.1` and HTML-escapes every diff line, path, bucket and finding via `html.escape()` to prevent stored XSS from hostile PR content.
3. **Secret Redaction:** DS005 never echoes matched credential strings into JSON, Markdown, SARIF, or HTML output. The finding evidence is always `[REDACTED]`.
4. **No Telemetry:** There is no analytics, crash reporting, update check or phone-home of any kind.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub Security Advisories ("Report a vulnerability" on the Security tab of this repository) or by email to info@shenouda.nl. Do not open a public issue for exploitable findings.
