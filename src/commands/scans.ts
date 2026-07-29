import { Command, Options } from "@effect/cli";
import { Effect } from "effect";
import { Strix } from "../client";
import * as fmt from "../formatters";
import { SCAN_STATUSES } from "../types";
import { choiceOpt, jsonOption, limitOpt, orUndef, render } from "./common";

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
    repo: Options.text("repo").pipe(
      Options.withDescription("Filter by repository id."),
      Options.optional,
    ),
    limit: limitOpt(50),
  },
  ({ json, status, type, repo, limit }) =>
    Effect.gen(function* () {
      const strix = yield* Strix;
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

export const scanCommands = [scans];
