/**
 * Domain types for the Strix CLI.
 *
 * These are plain, serialisable shapes mirroring the Strix v1 API. Both the text
 * formatters and `--json` output read from them, so field names here ARE the
 * documented `--json` contract. Fields are kept close to the API's own names so
 * an agent can cross-reference the Strix docs.
 */

export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const STATUSES = ["open", "in_progress", "fixed", "ignored"] as const;
export type Status = (typeof STATUSES)[number];

export const SCAN_STATUSES = [
  "pending",
  "running",
  "completed",
  "failed",
  "cancelled",
] as const;
export type ScanStatus = (typeof SCAN_STATUSES)[number];

export type FixEffort = "trivial" | "low" | "medium" | "high";

/** Repo coordinates a finding maps to — the routing key for your fixing agents. */
export interface LocationMeta {
  provider?: string;
  repo_url?: string;
  branch?: string;
}

/** Row shape from `GET /vulnerabilities` (list). */
export interface VulnerabilitySummary {
  id: string;
  scan_id: string;
  title: string;
  target?: string | null;
  severity: Severity;
  cve?: string | null;
  cvss?: number | null;
  status: Status;
  created_at: string;
  display_number?: number | null;
}

/**
 * Full object from `GET /vulnerabilities/{id}`. Everything a fixing agent needs
 * is here: `remediation_steps`, the `code_*` before/after/diff, `code_locations`
 * + `location_meta` (which repo/branch/file), and the PoC.
 */
export interface Vulnerability {
  id: string;
  scan_id?: string | null;
  pr_review_id?: string | null;
  title: string;
  description: string;
  cve?: string | null;
  cvss?: number | null;
  created_at: string;
  status: Status;
  severity: Severity;
  original_severity?: Severity;
  impact?: string | null;
  endpoint?: string | null;
  method?: string | null;
  target?: string | null;
  technical_analysis?: string | null;
  poc_description?: string | null;
  poc_script_code?: string | null;
  code_diff?: string | null;
  code_file?: string | null;
  code_before?: string | null;
  code_after?: string | null;
  cwe?: string[] | null;
  code_locations?: unknown[] | null;
  remediation_steps?: string | null;
  fix_pr_body?: string | null;
  evidence?: string | null;
  assumptions?: string | null;
  fix_effort?: FixEffort;
  status_changed_at?: string | null;
  status_changed_by?: string | null;
  status_note?: string | null;
  display_number?: number | null;
  location_meta?: LocationMeta | null;
  fix_pr_eligible?: boolean;
  fix_pr_reason?: string | null;
  fix_pr_url?: string | null;
}

export interface VulnerabilityFilter {
  status?: Status;
  severity?: Severity;
  scanId?: string;
  repositoryId?: string;
  domainId?: string;
  search?: string;
  /** Keep only findings whose target matches one of these (substring, case-insensitive). */
  includeRepos?: string[];
  /** Drop findings whose target matches any of these (wins over includeRepos). */
  excludeRepos?: string[];
  sortBy?: "cvss" | "created_at";
  sortOrder?: "asc" | "desc";
  limit?: number;
}

export interface UpdateStatusInput {
  status: Status;
  note?: string;
}

export interface UpdateSeverityInput {
  severity: Severity;
  reason: string;
}

/**
 * Result of the composite `resolve` (PATCH status=fixed, then POST retest).
 * `retest_queued: false` means the finding WAS marked fixed but the retest
 * could not be queued — the caller must run `strix retest <id>` so Strix
 * actually re-verifies the fix.
 */
export interface ResolveResult {
  vulnerability: Vulnerability;
  retest_queued: boolean;
  /** displayMessage of the retest failure; only set when retest_queued is false. */
  retest_error?: string;
}

/** Result of a vulnerability listing; `truncated` means the page cap was hit
 *  before the queue was exhausted — the list may be incomplete. */
export interface VulnListResult {
  items: VulnerabilitySummary[];
  truncated: boolean;
}

/** Row shape summarised from `GET /scans`. */
export interface ScanSummary {
  id: string;
  title: string;
  scan_type: string;
  status: ScanStatus;
  is_retest: boolean;
  created_at: string;
  completed_at?: string | null;
}

export interface ScanFilter {
  status?: ScanStatus;
  scanType?: "whitebox" | "blackbox";
  domainId?: string;
  repositoryId?: string;
  limit?: number;
}

export interface PaginationMeta {
  page: number;
  limit: number;
  total_items: number;
  total_pages: number;
  has_next: boolean;
  has_prev: boolean;
}

/** The authenticated organization, used to verify a token (`auth` commands). */
export interface Org {
  id: string;
  name: string;
  createdAt?: string;
}
