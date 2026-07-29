import { ConfigError, Effect, Redacted } from "effect";
import { STRIX_BASE_URL, strixApiToken } from "./config";
import {
  mapHttpError,
  mapNetworkError,
  StrixApiError,
  type StrixCliError,
} from "./errors";
import type {
  Org,
  ResolveResult,
  ScanFilter,
  ScanSummary,
  UpdateSeverityInput,
  UpdateStatusInput,
  Vulnerability,
  VulnerabilityFilter,
  VulnerabilitySummary,
} from "./types";

interface Paginated<A> {
  items: A[];
  meta?: { has_next?: boolean };
}

const DEFAULT_LIMIT = 50;
const MAX_PAGE = 100;
const MAX_PAGES = 20;

/**
 * Repo scoping is done client-side against the finding's `target` (repo slug for
 * whitebox scans, host/URL for blackbox). Exclusion wins over inclusion. The API
 * only supports a single `repository_id`, so filtering here uniformly handles
 * repo slugs AND URL hosts, multiple values, and exclusion.
 */
export const matchesRepoFilter = (
  target: string | null | undefined,
  include?: readonly string[],
  exclude?: readonly string[],
): boolean => {
  const hay = (target ?? "").toLowerCase();
  if (exclude?.some((p) => hay.includes(p.toLowerCase()))) return false;
  if (include && include.length > 0)
    return include.some((p) => hay.includes(p.toLowerCase()));
  return true;
};

/**
 * The Strix v1 REST API, exposed as an Effect service. Every method returns an
 * Effect whose error channel is the typed {@link StrixCliError} union — raw HTTP
 * failures are routed through {@link mapHttpError} by the single `request`
 * helper, so error handling is never copy-pasted.
 *
 * `Strix.Default` is the stable layer; it reads `STRIX_API_TOKEN` via `Config`.
 */
export class Strix extends Effect.Service<Strix>()("Strix", {
  effect: Effect.gen(function* () {
    // Read the token lazily on first use, so `strix --help` never needs one.
    const getToken = yield* Effect.cached(
      Effect.map(strixApiToken, (t) => Redacted.value(t)),
    );

    const request = <A>(
      operation: string,
      method: string,
      path: string,
      body?: unknown,
    ): Effect.Effect<A, StrixCliError | ConfigError.ConfigError> =>
      getToken.pipe(
        Effect.flatMap((token) =>
          performRequest<A>(operation, method, path, token, body),
        ),
      );

    const listVulnerabilities = (filter?: VulnerabilityFilter) =>
      Effect.gen(function* () {
        const wanted = filter?.limit ?? DEFAULT_LIMIT;
        const scoped =
          (filter?.includeRepos?.length ?? 0) > 0 ||
          (filter?.excludeRepos?.length ?? 0) > 0;
        // With a repo filter we page through and match client-side; otherwise
        // one page sized to the request is enough.
        const pageSize = scoped ? MAX_PAGE : Math.min(wanted, MAX_PAGE);
        const acc: VulnerabilitySummary[] = [];
        for (let page = 1; page <= MAX_PAGES; page++) {
          const res = yield* request<Paginated<VulnerabilitySummary>>(
            "listVulnerabilities",
            "GET",
            `/vulnerabilities${vulnQuery(filter, page, pageSize)}`,
          );
          for (const v of res.items) {
            if (matchesRepoFilter(v.target, filter?.includeRepos, filter?.excludeRepos))
              acc.push(v);
          }
          if (acc.length >= wanted || !res.meta?.has_next) break;
        }
        return acc.slice(0, wanted);
      });

    const getVulnerability = (id: string) =>
      request<Vulnerability>("getVulnerability", "GET", `/vulnerabilities/${id}`);

    const getVulnerabilityHistory = (id: string) =>
      request<Record<string, unknown>>(
        "getVulnerabilityHistory",
        "GET",
        `/vulnerabilities/${id}/history`,
      );

    const updateStatus = (id: string, input: UpdateStatusInput) =>
      request<Vulnerability>(
        "updateStatus",
        "PATCH",
        `/vulnerabilities/${id}`,
        input.note ? { status: input.status, note: input.note } : { status: input.status },
      );

    const updateSeverity = (id: string, input: UpdateSeverityInput) =>
      request<Vulnerability>("updateSeverity", "PATCH", `/vulnerabilities/${id}`, {
        severity: input.severity,
        severity_reason: input.reason,
      });

    const retest = (id: string) =>
      request<Record<string, unknown>>(
        "retest",
        "POST",
        `/vulnerabilities/${id}/retest`,
      );

    // The full clear-out pipeline: mark the finding fixed, then queue a retest
    // so Strix re-verifies it's actually gone before it drops out of the queue.
    // If the retest call fails after the status update succeeded, we
    // deliberately catch EVERY failure and fold it into the result — the
    // caller must learn the finding is now `fixed` with no retest queued.
    const resolve = (id: string, note: string) =>
      updateStatus(id, { status: "fixed", note }).pipe(
        Effect.flatMap((vulnerability) =>
          retest(id).pipe(
            Effect.map((): ResolveResult => ({ vulnerability, retest_queued: true })),
            Effect.catchAll((error) =>
              Effect.succeed<ResolveResult>({
                vulnerability,
                retest_queued: false,
                retest_error: ConfigError.isConfigError(error)
                  ? String(error)
                  : error.displayMessage,
              }),
            ),
          ),
        ),
      );

    const listScans = (filter?: ScanFilter) =>
      request<Paginated<ScanSummary>>(
        "listScans",
        "GET",
        `/scans${scanQuery(filter)}`,
      ).pipe(Effect.map((page) => page.items));

    const whoami = () => request<Org>("whoami", "GET", "/organization");

    return {
      listVulnerabilities,
      getVulnerability,
      getVulnerabilityHistory,
      updateStatus,
      updateSeverity,
      retest,
      resolve,
      listScans,
      whoami,
    };
  }),
}) {}

/**
 * Verify a token by fetching the organization with a throwaway request. Used by
 * `auth login` to confirm a token works *before* persisting it — independent of
 * the configured {@link Strix} service.
 */
export const verifyApiToken = (
  token: string,
): Effect.Effect<Org, StrixCliError> =>
  performRequest<Org>("verifyApiToken", "GET", "/organization", token);

// ============================================
// Module-level helpers (kept out of the service generator for readability)
// ============================================

/** The single place an HTTP round-trip happens. Maps status → typed error. */
const performRequest = <A>(
  operation: string,
  method: string,
  path: string,
  token: string,
  body?: unknown,
): Effect.Effect<A, StrixCliError> =>
  Effect.tryPromise({
    try: () =>
      fetch(`${STRIX_BASE_URL}${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      }),
    catch: mapNetworkError(operation),
  }).pipe(Effect.flatMap((res) => parseResponse<A>(operation, res)));

const parseResponse = <A>(
  operation: string,
  res: Response,
): Effect.Effect<A, StrixCliError> =>
  Effect.tryPromise({
    try: () => res.text(),
    catch: mapNetworkError(operation),
  }).pipe(
    Effect.flatMap((text) => {
      if (!res.ok) {
        return Effect.fail(mapHttpError(operation)(res.status, detailOf(text)));
      }
      if (text.length === 0) return Effect.succeed({} as A);
      return Effect.try({
        try: () => JSON.parse(text) as A,
        catch: () =>
          new StrixApiError({
            operation,
            message: "Response was not valid JSON.",
            status: res.status,
          }),
      });
    }),
  );

/** Pull Strix's `ErrorResponse.detail` out of an error body; fall back to raw. */
const detailOf = (text: string): string => {
  if (text.length === 0) return "";
  try {
    const parsed = JSON.parse(text) as { detail?: unknown };
    if (typeof parsed.detail === "string") return parsed.detail;
  } catch {
    // not JSON — fall through to the raw text
  }
  return text.slice(0, 500);
};

const appendParam = (params: URLSearchParams, key: string, value: unknown) => {
  if (value !== undefined && value !== null) params.set(key, String(value));
};

const vulnQuery = (
  filter: VulnerabilityFilter | undefined,
  page: number,
  pageSize: number,
): string => {
  const p = new URLSearchParams();
  p.set("page", String(page));
  p.set("limit", String(pageSize));
  appendParam(p, "status", filter?.status);
  appendParam(p, "severity", filter?.severity);
  appendParam(p, "scan_id", filter?.scanId);
  appendParam(p, "repository_id", filter?.repositoryId);
  appendParam(p, "domain_id", filter?.domainId);
  appendParam(p, "search", filter?.search);
  appendParam(p, "sort_by", filter?.sortBy);
  appendParam(p, "sort_order", filter?.sortOrder);
  return `?${p.toString()}`;
};

const scanQuery = (filter?: ScanFilter): string => {
  const p = new URLSearchParams();
  p.set("limit", String(Math.min(filter?.limit ?? DEFAULT_LIMIT, MAX_PAGE)));
  appendParam(p, "status", filter?.status);
  appendParam(p, "scan_type", filter?.scanType);
  appendParam(p, "domain_id", filter?.domainId);
  appendParam(p, "repository_id", filter?.repositoryId);
  return `?${p.toString()}`;
};
