import { Args, Command, Options } from "@effect/cli";
import { Console, Effect } from "effect";
import { Strix } from "../client";
import * as fmt from "../formatters";
import { SEVERITIES, STATUSES } from "../types";
import { choiceOpt, jsonOption, limitOpt, orUndef, render } from "./common";

const idArg = Args.text({ name: "id" }).pipe(
  Args.withDescription("Vulnerability id (UUID)."),
);

// Mirrors client.ts's MAX_PAGES (20) x MAX_PAGE (100) — the hard cap on how
// many findings a single `vulns` call will scan before giving up.
const MAX_SCANNED = 2000;

const vulns = Command.make(
  "vulns",
  {
    json: jsonOption,
    status: choiceOpt("status", STATUSES, "Filter by status."),
    severity: choiceOpt("severity", SEVERITIES, "Filter by severity."),
    scan: Options.text("scan").pipe(
      Options.withDescription("Filter by scan id."),
      Options.optional,
    ),
    repo: Options.text("repo").pipe(
      Options.withDescription(
        "Only findings whose target matches this repo/host (e.g. 'vault'). Repeatable.",
      ),
      Options.repeated,
    ),
    notRepo: Options.text("not-repo").pipe(
      Options.withDescription(
        "Exclude findings whose target matches this repo/host (e.g. 'platform', 'sandbox'). Repeatable; wins over --repo.",
      ),
      Options.repeated,
    ),
    search: Options.text("search").pipe(
      Options.withDescription("Full-text search across findings."),
      Options.optional,
    ),
    limit: limitOpt(50),
  },
  ({ json, status, severity, scan, repo, notRepo, search, limit }) =>
    Effect.gen(function* () {
      const strix = yield* Strix;
      const result = yield* strix.listVulnerabilities({
        status: orUndef(status),
        severity: orUndef(severity),
        scanId: orUndef(scan),
        includeRepos: repo,
        excludeRepos: notRepo,
        search: orUndef(search),
        sortBy: "cvss",
        sortOrder: "desc",
        limit,
      });
      yield* render(json, result.items, () => fmt.formatVulnListCSV(result.items));
      if (result.truncated) {
        yield* Console.error(
          `Warning: result truncated after scanning ${MAX_SCANNED} findings; narrow the filter (--status/--severity/--scan) for a complete view.`,
        );
      }
    }),
).pipe(
  Command.withDescription(
    "List vulnerabilities (the fix queue). Scope with --repo / --not-repo, filter by --status, --severity, --scan, --search.",
  ),
);

const vuln = Command.make(
  "vuln",
  { json: jsonOption, id: idArg },
  ({ json, id }) =>
    Effect.gen(function* () {
      const strix = yield* Strix;
      const data = yield* strix.getVulnerability(id);
      yield* render(json, data, () => fmt.formatVulnDetail(data));
    }),
).pipe(Command.withDescription("Show full details for one vulnerability."));

const brief = Command.make(
  "brief",
  { json: jsonOption, id: idArg },
  ({ json, id }) =>
    Effect.gen(function* () {
      const strix = yield* Strix;
      const data = yield* strix.getVulnerability(id);
      // Even with --json we hand back the raw vuln; the brief is the text mode.
      yield* render(json, data, () => fmt.formatBrief(data));
    }),
).pipe(
  Command.withDescription(
    "Emit a self-contained Markdown remediation packet for a fixing agent.",
  ),
);

const history = Command.make(
  "history",
  { json: jsonOption, id: idArg },
  ({ json, id }) =>
    Effect.gen(function* () {
      const strix = yield* Strix;
      const data = yield* strix.getVulnerabilityHistory(id);
      yield* render(json, data, () => JSON.stringify(data, null, 2));
    }),
).pipe(
  Command.withDescription(
    "Show the audit trail (status/severity changes, retests) for a vulnerability.",
  ),
);

const status = Command.make(
  "status",
  {
    json: jsonOption,
    id: idArg,
    newStatus: Args.choice(
      STATUSES.map((s) => [s, s] as const),
    ).pipe(Args.withDescription("New status: open | in_progress | fixed | ignored.")),
    note: Options.text("note").pipe(
      Options.withDescription("Optional note recorded with the change."),
      Options.optional,
    ),
  },
  ({ json, id, newStatus, note }) =>
    Effect.gen(function* () {
      const strix = yield* Strix;
      const data = yield* strix.updateStatus(id, {
        status: newStatus,
        note: orUndef(note),
      });
      yield* render(json, data, () => fmt.formatUpdatedVuln(data));
    }),
).pipe(Command.withDescription("Update a vulnerability's status."));

const severity = Command.make(
  "severity",
  {
    json: jsonOption,
    id: idArg,
    newSeverity: Args.choice(
      SEVERITIES.map((s) => [s, s] as const),
    ).pipe(Args.withDescription("New severity: critical | high | medium | low.")),
    reason: Options.text("reason").pipe(
      Options.withDescription("Reason for the override (required by the API)."),
    ),
  },
  ({ json, id, newSeverity, reason }) =>
    Effect.gen(function* () {
      const strix = yield* Strix;
      const data = yield* strix.updateSeverity(id, {
        severity: newSeverity,
        reason,
      });
      yield* render(json, data, () => fmt.formatUpdatedVuln(data));
    }),
).pipe(Command.withDescription("Override a vulnerability's severity (--reason required)."));

const retest = Command.make(
  "retest",
  { json: jsonOption, id: idArg },
  ({ json, id }) =>
    Effect.gen(function* () {
      const strix = yield* Strix;
      const data = yield* strix.retest(id);
      yield* render(json, data, () => fmt.formatRetest(id));
    }),
).pipe(
  Command.withDescription(
    "Queue a re-verification to confirm a fix resolved the finding.",
  ),
);

const resolve = Command.make(
  "resolve",
  {
    json: jsonOption,
    id: idArg,
    note: Options.text("note").pipe(
      Options.withDescription(
        "Why it's resolved — e.g. the PR/commit that fixed it, or 'already fixed in <ref>' for stale findings. Required for the audit trail.",
      ),
    ),
  },
  ({ json, id, note }) =>
    Effect.gen(function* () {
      const strix = yield* Strix;
      const data = yield* strix.resolve(id, note);
      yield* render(json, data, () => fmt.formatResolved(data));
      if (!data.retest_queued) {
        return yield* Effect.sync(() => {
          process.exitCode = 1;
        });
      }
    }),
).pipe(
  Command.withDescription(
    "Full clear-out pipeline: mark a finding fixed (--note required) and queue a retest so Strix re-verifies and clears it. Use for finished fixes and for stale findings already resolved in code.",
  ),
);

export const vulnCommands = [
  vulns,
  vuln,
  brief,
  history,
  status,
  severity,
  retest,
  resolve,
] as const;
