# strix-cli

A fast, single-binary CLI for [Strix](https://strix.ai) pentest findings — built
to be driven equally well by a human and by AI fixing agents.

If you run Strix for automated pentests, this CLI pulls the findings out so your
own agents (or you) can read each vulnerability, understand exactly how to fix
it, fix it in your codebase's own conventions, then mark it fixed and
re-verify. Strix's own "create a fix PR" feature is deliberately **not**
wired — fixes land through your agents and your review flow.

Every command speaks two languages: human-friendly text/CSV by default, and
stable, documented **`--json`** for scripts and agents. It's a typed
[Effect](https://effect.website) app under the hood, compiled to one `strix`
binary with [Bun](https://bun.sh).

```bash
strix vulns --status open --severity critical      # the fix queue, worst first
strix brief <vuln-id>                               # a self-contained fix packet for an agent
strix status <vuln-id> fixed --note "acme/api#123"  # record the fix
strix retest <vuln-id>                              # ask Strix to re-verify
```

## The agent fix loop

`strix brief <id>` is the centre of gravity. It emits a self-contained Markdown
remediation packet — title, severity, CWE/CVSS, the repo/branch/file it lives in,
what's wrong, the proof-of-concept, the remediation steps, and Strix's suggested
before/after/diff — everything an agent needs to fix the finding without a second
API call. Pipe it straight into an agent:

```bash
strix vulns --status open --json | jq -r '.[].id' | while read id; do
  strix brief "$id" > "/tmp/$id.md"      # hand each packet to a fixing agent
done
```

A typical loop per finding:

1. `strix brief <id>` → hand to the fixing agent, which locates the code via the
   **Where** line (`location_meta.repo_url` + `branch` + `code_file`).
2. The agent fixes it in-repo, in your conventions, and opens a PR.
3. `strix resolve <id> --note "<PR link>"` → marks it fixed **and** queues a
   retest in one step, so Strix re-verifies and the finding clears from the queue.

`resolve` is also the tool for **stale findings**. Some findings are old and may
already be fixed in the current code. Point an agent at the queue, have it check
each finding against the code, and for anything already resolved:

```bash
strix resolve <id> --note "already fixed in <commit/PR>"
```

The retest is what actually clears it out of Strix — the agent's claim gets
verified rather than taken on trust.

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

## Install

Requires [Bun](https://bun.sh) (`curl -fsSL https://bun.sh/install | bash`).

Run it directly, no install:

```bash
bunx @ohitslaurence/strix-cli --help
```

Or install globally:

```bash
bun install -g @ohitslaurence/strix-cli
strix --help
```

Or build the standalone binary from source:

```bash
git clone https://github.com/ohitslaurence/strix-cli && cd strix-cli
bun install
bun run build                                  # compiles dist/strix
ln -s "$PWD/dist/strix" ~/.local/bin/strix     # put it on your PATH
```

Verify:

```bash
strix --version
strix --help
```

## Quickstart (20 seconds)

```bash
bun install -g @ohitslaurence/strix-cli
strix auth login                               # paste your token (see "Authentication")
strix vulns --status open
```

## Authentication

The CLI needs a **Strix API token**. Create one in the Strix app under
**Settings → API Access**. Give it the scopes the CLI uses:

- `vulnerabilities:read` — `vulns`, `vuln`, `brief`, `history`
- `vulnerabilities:write` — `status`, `severity`, `retest`
- `scans:read` — `scans`

`auth login` verifies the token and saves it:

```bash
strix auth login                      # prompts for the token (input hidden)
strix auth status                     # → Authenticated to <org>
strix auth login --token strix_xxx    # non-interactive (CI / agents)
strix auth logout                     # remove the saved token
```

`auth login` stores the token in `~/.config/strix/env` (mode `0600`). Prefer not
to persist it? Export it instead — the **environment takes precedence** over the
file:

```bash
export STRIX_API_TOKEN=strix_xxx
```

**Never commit your token** — the repo's `.gitignore` excludes `.env`.

## Commands

| Command | What it does |
| --- | --- |
| `strix vulns [--repo --not-repo --status --severity --scan --search --limit]` | List findings (the fix queue), highest CVSS first. |
| `strix vuln <id>` | Full detail for one finding. |
| `strix brief <id>` | Markdown remediation packet for a fixing agent. |
| `strix resolve <id> --note` | Full clear-out: mark fixed **and** retest. For finished fixes and stale/already-fixed findings. |
| `strix history <id>` | Audit trail of status/severity changes and retests. |
| `strix status <id> <open\|in_progress\|fixed\|ignored> [--note]` | Update status only. |
| `strix severity <id> <critical\|high\|medium\|low> --reason` | Override severity. |
| `strix retest <id>` | Queue a re-verification after a fix. |
| `strix scans [--status --type --repo --limit]` | List pentest scans. |

## Output modes

Default output is compact and human-readable (CSV for lists, text for detail):

```text
$ strix vulns --limit 2
id,ref,severity,status,cvss,title,target
7c1e…,STRIX-42,critical,open,9.8,SQL injection in /login,https://app.example.com
9b0a…,STRIX-41,high,open,7.5,Reflected XSS in search,https://app.example.com
```

Add `--json` to any command for stable, machine-readable output — field names
mirror the Strix API, so an agent can cross-reference the Strix docs directly.
`strix brief --json` returns the raw vulnerability object (the Markdown packet is
the default text mode).

## Scope note

The Strix API can also create fix PRs itself (`create-fix-pr`) and export
findings to ticketing providers. Those are intentionally **not** exposed here —
this tool's job is to feed findings to your own fixing agents and track the
result. See `AGENTS.md` if you want to add them.
