import { Command, Options } from "@effect/cli";
import { Console, Effect } from "effect";
import { Strix } from "../client";
import * as fmt from "../formatters";
import { SCAN_STATUSES } from "../types";
import { choiceOpt, jsonOption, limitOpt, orUndef, render } from "./common";

// Mirrors client.ts's MAX_PAGE — the Strix `/scans` API caps page size here.
const SCANS_PAGE_CAP = 100;

const scans = Command.make(
  "scans",
  {
    json: jsonOption,
    status: choiceOpt("status", SCAN_STATUSES, "Filter by scan status."),
    type: choiceOpt(
      "type",
      ["whitebox", "blackbox"] as const,
      "Filter by scan type.",
    ),
    repo: Options.text("repository-id").pipe(
      Options.withDescription(
        "Filter by repository id (UUID — see your Strix workspace).",
      ),
      Options.optional,
    ),
    limit: limitOpt(50),
  },
  ({ json, status, type, repo, limit }) =>
    Effect.gen(function* () {
      const strix = yield* Strix;
      if (limit > SCANS_PAGE_CAP) {
        yield* Console.error(
          `Warning: the Strix scans API caps page size at ${SCANS_PAGE_CAP}; only ${SCANS_PAGE_CAP} will be returned.`,
        );
      }
      const data = yield* strix.listScans({
        status: orUndef(status),
        scanType: orUndef(type),
        repositoryId: orUndef(repo),
        limit,
      });
      yield* render(json, data, () => fmt.formatScanListCSV(data));
    }),
).pipe(
  Command.withDescription(
    "List pentest scans. Use a scan id with `strix vulns --scan <id>`.",
  ),
);

export const scanCommands = [scans] as const;
