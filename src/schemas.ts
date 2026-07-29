import { Schema } from "effect";
import type {
  LocationMeta,
  Org,
  ScanSummary,
  Vulnerability,
  VulnerabilitySummary,
} from "./types";

/**
 * Runtime response schemas for the Strix API.
 *
 * These are the source of truth for the `--json` contract: `parseResponse`
 * (`client.ts`) decodes every response body through one of these before it
 * reaches a formatter or `--json`. Each schema is annotated with the matching
 * interface from `types.ts` so the compiler proves schema <-> interface
 * agreement — no `as`-casting anywhere in the decode path. When the Strix API
 * grows a field, extend both the interface and its schema together.
 */

/** `field?: T | null` in types.ts => optional + nullable here. */
const optNull = <A, I, R>(s: Schema.Schema<A, I, R>) => Schema.optional(Schema.NullOr(s));

const SeveritySchema = Schema.Literal("critical", "high", "medium", "low");
const StatusSchema = Schema.Literal("open", "in_progress", "fixed", "ignored");
const ScanStatusSchema = Schema.Literal(
  "pending",
  "running",
  "completed",
  "failed",
  "cancelled",
);
const FixEffortSchema = Schema.Literal("trivial", "low", "medium", "high");

const LocationMetaSchema: Schema.Schema<LocationMeta> = Schema.Struct({
  provider: Schema.optional(Schema.String),
  repo_url: Schema.optional(Schema.String),
  branch: Schema.optional(Schema.String),
});

export const VulnerabilitySummarySchema: Schema.Schema<VulnerabilitySummary> =
  Schema.Struct({
    id: Schema.String,
    scan_id: Schema.String,
    title: Schema.String,
    target: optNull(Schema.String),
    severity: SeveritySchema,
    cve: optNull(Schema.String),
    cvss: optNull(Schema.Number),
    status: StatusSchema,
    created_at: Schema.String,
    display_number: optNull(Schema.Number),
  });

export const VulnerabilitySchema: Schema.Schema<Vulnerability> = Schema.Struct({
  id: Schema.String,
  scan_id: optNull(Schema.String),
  pr_review_id: optNull(Schema.String),
  title: Schema.String,
  description: Schema.String,
  cve: optNull(Schema.String),
  cvss: optNull(Schema.Number),
  created_at: Schema.String,
  status: StatusSchema,
  severity: SeveritySchema,
  original_severity: Schema.optional(SeveritySchema),
  impact: optNull(Schema.String),
  endpoint: optNull(Schema.String),
  method: optNull(Schema.String),
  target: optNull(Schema.String),
  technical_analysis: optNull(Schema.String),
  poc_description: optNull(Schema.String),
  poc_script_code: optNull(Schema.String),
  code_diff: optNull(Schema.String),
  code_file: optNull(Schema.String),
  code_before: optNull(Schema.String),
  code_after: optNull(Schema.String),
  cwe: optNull(Schema.mutable(Schema.Array(Schema.String))),
  code_locations: optNull(Schema.mutable(Schema.Array(Schema.Unknown))),
  remediation_steps: optNull(Schema.String),
  fix_pr_body: optNull(Schema.String),
  evidence: optNull(Schema.String),
  assumptions: optNull(Schema.String),
  fix_effort: Schema.optional(FixEffortSchema),
  status_changed_at: optNull(Schema.String),
  status_changed_by: optNull(Schema.String),
  status_note: optNull(Schema.String),
  display_number: optNull(Schema.Number),
  location_meta: optNull(LocationMetaSchema),
  fix_pr_eligible: Schema.optional(Schema.Boolean),
  fix_pr_reason: optNull(Schema.String),
  fix_pr_url: optNull(Schema.String),
});

export const ScanSummarySchema: Schema.Schema<ScanSummary> = Schema.Struct({
  id: Schema.String,
  title: Schema.String,
  scan_type: Schema.String,
  status: ScanStatusSchema,
  is_retest: Schema.Boolean,
  created_at: Schema.String,
  completed_at: optNull(Schema.String),
});

export const OrgSchema: Schema.Schema<Org> = Schema.Struct({
  id: Schema.String,
  name: Schema.String,
  createdAt: Schema.optional(Schema.String),
});

/** Shape of the paginated list envelope every `GET` list endpoint returns. */
export const PaginatedSchema = <A, I, R>(item: Schema.Schema<A, I, R>) =>
  Schema.Struct({
    items: Schema.Array(item),
    meta: Schema.optional(
      Schema.Struct({ has_next: Schema.optional(Schema.Boolean) }),
    ),
  });

/** For endpoints whose body shape isn't modeled (`history`, `retest`) — any
 *  JSON object passes through untouched, still ruling out non-object bodies. */
export const LooseRecordSchema = Schema.Record({
  key: Schema.String,
  value: Schema.Unknown,
});
