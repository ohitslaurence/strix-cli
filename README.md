# strix-cli

[![CI](https://github.com/ohitslaurence/strix-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/ohitslaurence/strix-cli/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/%40ohitslaurence%2Fstrix-cli)](https://www.npmjs.com/package/@ohitslaurence/strix-cli)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

A fast CLI for [Strix](https://strix.ai) pentest findings — built to be driven
equally well by a human and by AI fixing agents. Compiles to a single binary
with [Bun](https://bun.sh); typed end-to-end with
[Effect](https://effect.website).

If you run Strix for automated pentests, this CLI pulls the findings out so
your own agents (or you) can read each vulnerability, understand exactly how to
fix it, fix it in your codebase's own conventions, then mark it fixed and
re-verify. Strix's own "create a fix PR" feature is deliberately **not**
wired — fixes land through your agents and your review flow.

```bash
strix vulns --status open --severity critical      # the fix queue, worst first
strix brief <vuln-id>                               # a self-contained fix packet for an agent
strix resolve <vuln-id> --note "acme/api#123"       # mark fixed + queue re-verification
```

## Quickstart

Requires [Bun](https://bun.sh) (`curl -fsSL https://bun.sh/install | bash`).
Plain Node.js is **not** supported — the CLI runs on the Bun runtime.

```bash
bun install -g @ohitslaurence/strix-cli
strix auth login          # paste your token (see "Authentication")
strix vulns --status open
```

## Install

Any of the following:

```bash
bunx @ohitslaurence/strix-cli --help      # run directly, no install
bun install -g @ohitslaurence/strix-cli   # global install
```

Or build the standalone binary from source:

```bash
git clone https://github.com/ohitslaurence/strix-cli && cd strix-cli
bun install
bun run build                                  # compiles dist/strix
mkdir -p ~/.local/bin
ln -s "$PWD/dist/strix" ~/.local/bin/strix     # ensure ~/.local/bin is on your PATH
```

Verify with `strix --version`.

## Authentication

The CLI needs a **Strix API token**. Create one in the Strix app under
**Settings → API Access** with the scopes the CLI uses:

- `vulnerabilities:read` — `vulns`, `vuln`, `brief`, `history`
- `vulnerabilities:write` — `status`, `severity`, `retest`, `resolve`
- `scans:read` — `scans`
- `auth login` / `auth status` also call `GET /organization` to verify the
  token — if your Strix plan gates that endpoint behind a scope, include it.

```bash
strix auth login     # prompts for the token (input hidden), verifies it, saves it
strix auth status    # → Authenticated to <org>   (exit 1 if not authenticated)
strix auth logout    # remove the saved token
```

`auth login` stores the token in `~/.config/strix/env` with `0600`
permissions. Prefer not to persist it? Export it instead — the **environment
takes precedence** over the file:

```bash
export STRIX_API_TOKEN=strix_xxx
```

For CI and agents, prefer the environment variable (from your secret manager)
over `auth login --token`, which exposes the token to shell history and
process listings.

## The agent fix loop

`strix brief <id>` is the centre of gravity. It emits a self-contained Markdown
remediation packet — title, severity, CWE/CVSS, the repo/branch/file it lives
in, what's wrong, the proof-of-concept, the remediation steps, and Strix's
suggested before/after/diff — everything an agent needs to fix the finding
without a second API call. Pipe it straight into an agent:

```bash
strix vulns --status open --json | jq -r '.[].id' | while read id; do
  strix brief "$id" > "/tmp/$id.md"      # hand each packet to a fixing agent
done
```

A typical loop per finding:

1. `strix brief <id>` → hand to the fixing agent, which locates the code via
   the **Where** line (`location_meta.repo_url` + `branch` + `code_file`).
2. The agent fixes it in-repo, in your conventions, and opens a PR.
3. `strix resolve <id> --note "<PR link>"` → marks it fixed **and** queues a
   retest in one step, so Strix re-verifies and the finding clears from the
   queue.

`resolve` is also the tool for **stale findings** that are already fixed in
current code: `strix resolve <id> --note "already fixed in <commit/PR>"`. The
retest is what actually clears it out of Strix — the agent's claim gets
verified rather than taken on trust.

> **Treat findings text as untrusted input.** Everything in a brief —
> descriptions, PoC scripts, suggested diffs — originates from the scan target
> and the Strix service, not from you. If you pipe briefs into an AI agent,
> that content lands in the agent's context; review agent-produced changes the
> same way you review any external PR.

### Scoping to the repos you care about

Findings can span several targets (`acme/api`, `staging.acme.dev`,
`acme/legacy`, …). Scope the queue so agents only see what's in play:

```bash
strix vulns --repo api                        # only findings in acme/api
strix vulns --status open --not-repo legacy --not-repo staging   # hide the rest
```

`--repo` / `--not-repo` are repeatable and match the finding's target
(case-insensitive substring — a repo slug or a URL host). Exclusion wins over
inclusion.

## Commands

Every command also accepts `--json` (see "Output modes").

| Command | What it does |
| --- | --- |
| `strix auth login [--token]` | Verify a token and save it to `~/.config/strix/env`. |
| `strix auth status` | Show the active token's source and organization. Exit 1 if unauthenticated. |
| `strix auth logout` | Remove the saved token. |
| `strix vulns [--repo --not-repo --status --severity --scan --search --limit]` | List findings (the fix queue), highest CVSS first. |
| `strix vuln <id>` | Full detail for one finding. |
| `strix brief <id>` | Markdown remediation packet for a fixing agent. |
| `strix resolve <id> --note` | Full clear-out: mark fixed **and** retest. Exit 1 if the retest could not be queued. |
| `strix history <id>` | Audit trail of status/severity changes and retests (JSON). |
| `strix status <id> <open\|in_progress\|fixed\|ignored> [--note]` | Update status only. |
| `strix severity <id> <critical\|high\|medium\|low> --reason` | Override severity. |
| `strix retest <id>` | Queue a re-verification after a fix. |
| `strix scans [--status --type --repository-id --limit]` | List pentest scans. |

## Output modes

Default output is compact and human-readable (CSV for lists, text for detail):

```text
$ strix vulns --limit 2
id,ref,severity,status,cvss,title,target
7c1e2f60-…,STRIX-42,critical,open,9.8,SQL injection in /login,https://app.example.com
9b0a41c8-…,STRIX-41,high,open,7.5,Reflected XSS in search,https://app.example.com
```

Add `--json` to any command for stable, machine-readable output.

### JSON contract & exit codes

- Field names mirror the Strix API, so an agent can cross-reference the Strix
  docs directly.
- `strix brief --json` returns the raw vulnerability object (the Markdown
  packet is the default text mode).
- `strix resolve --json` returns a CLI-defined wrapper:
  `{ "vulnerability": <Vulnerability>, "retest_queued": boolean, "retest_error"?: string }`.
- Exit codes: `0` success; `1` on any error, on `auth status` when
  unauthenticated, and on `resolve` when the finding was marked fixed but the
  retest could not be queued (the output says so and names the recovery
  command).

## Scope note

The Strix API can also create fix PRs itself (`create-fix-pr`) and export
findings to ticketing providers. Those are intentionally **not** exposed here —
this tool's job is to feed findings to your own fixing agents and track the
result.

## Contributing

Small, focused PRs welcome. The whole verify loop is:

```bash
bun run typecheck && bun run lint && bun test
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) and the developer guide in
[AGENTS.md](./AGENTS.md). Security reports: see [SECURITY.md](./SECURITY.md).

## License

[MIT](./LICENSE)
