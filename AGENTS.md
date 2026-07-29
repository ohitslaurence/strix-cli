# AGENTS.md — working on `strix-cli`

This file is for agents (and humans) hacking **on the CLI itself**. If you just
want to *use* the `strix` command, read the [README](./README.md) instead.

`CLAUDE.md` is a symlink to this file.

## What this is

A single-binary CLI for [Strix](https://strix.ai) pentest findings, written in
**TypeScript on Bun**, built with **[Effect](https://effect.website)** and
**[`@effect/cli`](https://github.com/Effect-TS/effect/tree/main/packages/cli)**.
It wraps the Strix v1 REST API behind a typed Effect service so every command has
a precise error channel and a `--json` mode.

The purpose is a **bring-your-own-agent fix loop**: pull findings from Strix →
hand each to *your own* fixing agents (never Strix's `create-fix-pr`) → fix
in-repo → mark `fixed` → `retest`.

## The Strix API

- Base URL: `https://app.strix.ai/api/v1`. Auth: `Authorization: Bearer <token>`.
- OpenAPI spec: `https://docs.app.strix.ai/openapi.json`. Vulnerability guide:
  `https://docs.app.strix.ai/guides/vulnerabilities`.
- The `Vulnerability` object already carries everything a fixer needs:
  `remediation_steps`, `code_before` / `code_after` / `code_diff`, `code_file`
  + `code_locations` + `location_meta` (repo_url / branch), `poc_description` /
  `poc_script_code`, `cwe`, `cvss`, `fix_effort`, `impact`, `technical_analysis`.
  `src/formatters.ts:formatBrief` is where those become an agent packet.
- Enums: severity `critical|high|medium|low`; status `open|in_progress|fixed|ignored`.
- Endpoints wired: `GET /vulnerabilities`, `GET /vulnerabilities/{id}`,
  `GET /vulnerabilities/{id}/history`, `PATCH /vulnerabilities/{id}` (status +
  severity), `POST /vulnerabilities/{id}/retest`, `GET /scans`, `GET /organization`.
- `strix resolve` is a **composite**, not a new endpoint: `PATCH status=fixed`
  then `POST retest` (`Strix.resolve` in `client.ts`). The retest is what clears
  a finding — always keep it, don't shortcut resolve to a bare status update.
- **Repo scoping is client-side.** The list API only takes a single
  `repository_id` (a UUID) and URL/blackbox findings have no repo at all, so
  `--repo` / `--not-repo` match the finding's `target` string via
  `matchesRepoFilter` (`client.ts`). `listVulnerabilities` pages through results
  (up to `MAX_PAGES`) when a repo filter is set, since matches can be sparse.
- **Intentionally NOT wired:** `create-fix-pr`, ticketing exports, webhooks.
  Webhooks (`vulnerability.created`, `scan.completed`) are the obvious next step
  if you want the loop to be event-driven instead of polled.

## Architecture

```
src/
  cli.ts              Entry point. Builds the root command, wires the layer,
                      renders typed failures, BunRuntime.runMain.
  client.ts           `Strix` — an Effect.Service wrapping the REST API via
                      fetch. One `performRequest` helper routes every response
                      through mapHttpError. Token read lazily so `--help` /
                      `auth` never force a call.
  config.ts           `strixApiToken` (Config.redacted) + STRIX_BASE_URL + a
                      ConfigProvider that falls back to ~/.config/strix/env.
  errors.ts           Schema.TaggedError per failure mode + `mapHttpError` /
                      `mapNetworkError`. Treat this as "the shared errors" module.
  auth.ts             Save/clear the token in ~/.config/strix/env and detect
                      where the active token resolves from (env vs file).
  types.ts            Plain, serialisable domain types (the --json contract),
                      mirroring the Strix API field names.
  formatters.ts       Human text/CSV formatters + `toJson` + `formatBrief`
                      (the agent remediation packet).
  commands/
    common.ts         Shared option helpers (jsonOption, choiceOpt, …) + `render`.
    auth.ts vulns.ts scans.ts   One @effect/cli Command per subcommand.
test/                 bun:test — formatters, brief packet, config parsing,
                      HTTP error mapping. Never hits the live API.
```

**Layers.** `Strix.Default` is the service layer; it reads config through
`ConfigProviderLive`. `cli.ts` composes everything with `Layer.mergeAll` and
calls `Effect.provide` **once** at the boundary.

**Errors.** Service methods fail with the typed `StrixCliError` union (plus a
`ConfigError` when the token is missing). The entry point catches those tags and
prints each error's `displayMessage`; a missing token is caught separately.

**Output.** Every command takes `--json`. Handlers call
`render(json, data, () => fmt.someText(data))`: with `--json` the raw domain
object is serialised by `toJson`; otherwise the text/CSV formatter runs. The two
modes are independent — never derive one from the other. `brief` is the one place
the text mode (Markdown) is the point; `--json` there returns the raw vuln.

## How to add a command end-to-end

1. **Service method** (`src/client.ts`): add a method inside the `Strix`
   service. Call `request("operationName", "GET", "/path")` so it inherits the
   typed error channel. Map the response to a plain type from `types.ts`.
2. **Formatter** (`src/formatters.ts`): add a `formatX` text function. JSON is
   automatic via `toJson`.
3. **Command** (`src/commands/<area>.ts`): `Command.make("name", { json: jsonOption, … }, handler)`.
   Use the helpers in `commands/common.ts`. Add it to the area's exported array.
4. **Register**: the area array is spread into `withSubcommands` in `cli.ts`.
5. **Test** (`test/`): cover the formatter and any non-trivial mapping.
6. **Verify**: `bun run typecheck && bun run lint && bun test`.

## Hard rules

- **No `as any` / `as unknown`.** `tsc --noEmit` must stay clean.
- **Never commit a secret.** This may be a public repo. The token is read only
  from the environment / `~/.config/strix/env`. `.env` is gitignored.
- **Conventional, scoped commits.**

## Build & dev

```bash
bun install
bun run dev -- vulns --status open   # run from source
bun run typecheck                    # tsc --noEmit
bun run lint                         # oxlint
bun test                             # unit tests
bun run build                        # compile dist/strix
```

The `@effect/language-service` plugin is enabled in `tsconfig.json` for editor
diagnostics (it flags the Effect anti-patterns below as you type).

---

## Effect anti-patterns (critical)

Non-negotiable house style. The `Schema.TaggedError` types live in
`src/errors.ts` — the single shared errors module for the whole CLI.

- **No `Effect.either` + manual `_tag` checking.** Use `catchAll` / `catchTag`
  or let errors propagate.
- **No throwaway error types for local flow control.** Reuse the errors in
  `src/errors.ts` or let service errors propagate and catch at the boundary.
- **No copy-paste error handling.** The single `performRequest` /
  `mapHttpError` path exists so response handling is never duplicated.
- **Decompose long generators** (~40 line cap); extract named sub-effects.
- **Prefer `catchTag` over `catchAll`** for typed errors.
- **Don't re-wrap errors needlessly.** Let typed errors propagate.
- **Never use global `Error` in Effect `catch` callbacks** — return a
  `Schema.TaggedError` subclass (`mapNetworkError` / `mapHttpError` do this).
- **Avoid stacking `Effect.provide` calls** — compose with `Layer.*`, provide
  once at the boundary.
- **Avoid callable live layers for shared services** — `Strix.Default` is a
  stable layer constant.
