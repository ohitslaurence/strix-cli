# Security Policy

strix-cli handles pentest findings and a Strix API token, so security reports
get priority.

## Reporting a vulnerability

Please do **not** open a public issue for security problems. Use
[GitHub private vulnerability reporting](https://github.com/ohitslaurence/strix-cli/security/advisories/new)
on this repository. Best-effort response within a week; no bounty program.

## Scope notes

- The API token is read from `STRIX_API_TOKEN` or `~/.config/strix/env`
  (written with `0600` permissions). It is never logged by the CLI.
- Finding content returned by the Strix API (descriptions, PoC code, diffs) is
  treated as untrusted input — see the README's agent-loop section.
