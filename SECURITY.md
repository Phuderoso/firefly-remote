# Security Policy

## Supported versions
| Component | Supported |
|---|---|
| firefly-nexus (PyPI) latest minor | yes |
| Firefly plugin latest release | yes |
| Firefly Remote (remote.firefly-nexus.limeprime.online) | yes |

Older versions get fixes only when the issue is critical.

## Reporting a vulnerability
Please **do not** open a public issue for security problems.

- Email: **nexus@limeprime.online** with the subject `SECURITY: <short title>`
- Or use GitHub's private vulnerability reporting ("Report a vulnerability" in the Security tab).

Include what you found, how to reproduce it, the affected version or URL, and the impact you expect.

## What to expect
This is a small volunteer project, so these are goals, not guarantees:
- We aim to acknowledge reports within 3 days.
- We aim to share a first assessment within 7 days.
- High-severity issues are fixed or mitigated as fast as we can.
- Credit in the release notes if you want it.

## Scope
In scope: the `firefly-nexus` package, the Firefly plugin (Cursor, Claude Code, Claude Desktop `.mcpb`, Gemini CLI), and Firefly Remote.
Out of scope: denial of service by volume against the free hosting plan, social engineering, and issues in third-party apps that host the plugin.

Please give us reasonable time to fix an issue before disclosing it publicly. We will not take legal action against good-faith research that follows this policy.
