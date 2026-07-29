import { ConfigError, Effect, Redacted, Schedule, Schema } from "effect";
import { STRIX_BASE_URL, strixApiToken } from "./config";
import {
  mapHttpError,
  mapNetworkError,
  NetworkError,
  StrixApiError,
  type StrixCliError,
} from "./errors";
import {
  LooseRecordSchema,
  OrgSchema,
  PaginatedSchema,
  ScanSummarySchema,
  VulnerabilitySchema,
  VulnerabilitySummarySchema,
} from "./schemas";
import type {
  Org,
  ResolveResult,
  ScanFilter,
  UpdateSeverityInput,
  UpdateStatusInput,
  VulnListResult,
  VulnerabilityFilter,
  VulnerabilitySummary,
} from "./types";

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

    const request = <A, I>(
      operation: string,
      method: string,
      path: string,
      schema: Schema.Schema<A, I>,
      body?: unknown,
    ): Effect.Effect<A, StrixCliError | ConfigError.ConfigError> =>
      getToken.pipe(
        Effect.flatMap((token) =>
          performRequest(operation, method, path, token, schema, body),
        ),
      );

    const listVulnerabilities = (
      filter?: VulnerabilityFilter,
    ): Effect.Effect<VulnListResult, StrixCliError | ConfigError.ConfigError> =>
      Effect.gen(function* () {
        const wanted = filter?.limit ?? DEFAULT_LIMIT;
        const scoped =
          (filter?.includeRepos?.length ?? 0) > 0 ||
          (filter?.excludeRepos?.length ?? 0) > 0;
        // One page sized to the request is enough when the request is
        // unscoped AND fits in a single page (limit <= 100). A repo filter
        // pages through up to MAX_PAGES since matches can be sparse, and so
        // does any unscoped request asking for more than MAX_PAGE results.
        const pageSize = scoped ? MAX_PAGE : Math.min(wanted, MAX_PAGE);
        const acc: VulnerabilitySummary[] = [];
        let truncated = false;
        for (let page = 1; page <= MAX_PAGES; page++) {
          const res = yield* request(
            "listVulnerabilities",
            "GET",
            `/vulnerabilities${vulnQuery(filter, page, pageSize)}`,
            PaginatedSchema(VulnerabilitySummarySchema),
          );
          for (const v of res.items) {
            if (matchesRepoFilter(v.target, filter?.includeRepos, filter?.excludeRepos))
              acc.push(v);
          }
          if (acc.length >= wanted || !res.meta?.has_next) break;
          // Reached the last iteration without satisfying the break
          // condition above: still short of `wanted` with more pages
          // available — the queue may be larger than what we return.
          if (page === MAX_PAGES) truncated = true;
        }
        return { items: acc.slice(0, wanted), truncated };
      });

    const getVulnerability = (id: string) =>
      request("getVulnerability", "GET", vulnPath(id), VulnerabilitySchema);

    const getVulnerabilityHistory = (id: string) =>
      request(
        "getVulnerabilityHistory",
        "GET",
        vulnPath(id, "/history"),
        LooseRecordSchema,
      );

    const updateStatus = (id: string, input: UpdateStatusInput) =>
      request(
        "updateStatus",
        "PATCH",
        vulnPath(id),
        VulnerabilitySchema,
        input.note ? { status: input.status, note: input.note } : { status: input.status },
      );

    const updateSeverity = (id: string, input: UpdateSeverityInput) =>
      request("updateSeverity", "PATCH", vulnPath(id), VulnerabilitySchema, {
        severity: input.severity,
        severity_reason: input.reason,
      });

    const retest = (id: string) =>
      request("retest", "POST", vulnPath(id, "/retest"), LooseRecordSchema);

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
      request(
        "listScans",
        "GET",
        `/scans${scanQuery(filter)}`,
        PaginatedSchema(ScanSummarySchema),
      ).pipe(Effect.map((page) => page.items));

    const whoami = () => request("whoami", "GET", "/organization", OrgSchema);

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
  performRequest("verifyApiToken", "GET", "/organization", token, OrgSchema);

// ============================================
// Module-level helpers (kept out of the service generator for readability)
// ============================================

/** `/vulnerabilities/{id}` (+ optional suffix), with `id` encoded so a
 *  slash/space/`#` in a finding id can't reshape the request path. */
const vulnPath = (id: string, suffix = ""): string =>
  `/vulnerabilities/${encodeURIComponent(id)}${suffix}`;

/**
 * The single place an HTTP round-trip happens. Maps status → typed error,
 * decodes the body through the caller's schema, times out after 30s, and
 * retries transient failures.
 *
 * Retries are capped at 2 attempts (exponential backoff from 500ms) and only
 * fire on transport errors, rate limits, or 5xx — a 4xx never retries, since
 * retrying a PATCH on a client error (e.g. 400) could duplicate side effects.
 */
const performRequest = <A, I>(
  operation: string,
  method: string,
  path: string,
  token: string,
  schema: Schema.Schema<A, I>,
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
  }).pipe(
    Effect.flatMap((res) => parseResponse(operation, res, schema)),
    Effect.timeoutFail({
      duration: "30 seconds",
      onTimeout: () =>
        new NetworkError({ operation, message: "Request timed out after 30s." }),
    }),
    Effect.retry({
      schedule: Schedule.exponential("500 millis"),
      times: 2,
      while: (e) =>
        e._tag === "NetworkError" ||
        e._tag === "RateLimitError" ||
        (e._tag === "StrixApiError" && (e.status ?? 0) >= 500),
    }),
  );

export const parseResponse = <A, I>(
  operation: string,
  res: Response,
  schema: Schema.Schema<A, I>,
): Effect.Effect<A, StrixCliError> =>
  Effect.tryPromise({
    try: () => res.text(),
    catch: mapNetworkError(operation),
  }).pipe(
    Effect.flatMap((text) => {
      if (!res.ok) {
        return Effect.fail(mapHttpError(operation)(res.status, detailOf(text)));
      }
      return decodeBody(operation, res.status, schema, text);
    }),
  );

/**
 * Empty bodies decode as `{}` (so `LooseRecordSchema` accepts a bare 204/200
 * and a schema with required fields correctly fails instead of silently
 * producing `undefined` fields); non-empty bodies go through `JSON.parse`,
 * then get validated against `schema`. `onExcessProperty: "preserve"` is
 * deliberate —
 * the `--json` mode passes decoded objects straight through, and stripping
 * unknown fields would silently shrink that documented passthrough contract.
 */
const decodeBody = <A, I>(
  operation: string,
  status: number,
  schema: Schema.Schema<A, I>,
  text: string,
): Effect.Effect<A, StrixCliError> =>
  Effect.gen(function* () {
    const parsed: unknown =
      text.length === 0
        ? {}
        : yield* Effect.try({
            try: (): unknown => JSON.parse(text),
            catch: () =>
              new StrixApiError({
                operation,
                message: "Response was not valid JSON.",
                status,
              }),
          });
    return yield* Schema.decodeUnknown(schema)(parsed, {
      onExcessProperty: "preserve",
    }).pipe(
      Effect.mapError(
        () =>
          new StrixApiError({
            operation,
            message: "Response did not match the expected shape.",
            status,
          }),
      ),
    );
  });

const DetailSchema = Schema.Struct({ detail: Schema.optional(Schema.String) });

/** Pull Strix's `ErrorResponse.detail` out of a JSON error body. Non-JSON or
 *  shape-mismatched bodies (proxy/WAF pages, HTML) are dropped rather than
 *  echoed — the caller falls back to `HTTP <status>`. */
const detailOf = (text: string): string => {
  if (text.length === 0) return "";
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return "";
  }
  const decoded = Schema.decodeUnknownOption(DetailSchema)(parsed);
  if (decoded._tag === "None" || decoded.value.detail === undefined) return "";
  return decoded.value.detail.slice(0, 300);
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
