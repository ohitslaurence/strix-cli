import { Schema } from "effect";

/**
 * Tagged errors for the Strix CLI.
 *
 * This module is the single source of truth for the CLI's error channel.
 * Every failure mode is a
 * `Schema.TaggedError` so the Effect error channel stays precise and
 * `Effect.catchTag` can recover from one mode without swallowing the rest.
 *
 * Never put a bare `new Error(...)` in the error channel. Map raw HTTP failures
 * through {@link mapHttpError} / {@link mapNetworkError} so they become one of
 * these.
 */

/** Invalid or missing token, or the token lacks the scope for the resource. */
export class StrixAuthError extends Schema.TaggedError<StrixAuthError>()(
  "StrixAuthError",
  {
    operation: Schema.String,
    message: Schema.String,
  },
) {
  get displayMessage(): string {
    return `Authentication failed (${this.operation}): ${this.message}. Check STRIX_API_TOKEN and its scopes.`;
  }
}

/** The requested entity (vulnerability, scan, …) does not exist. */
export class StrixNotFoundError extends Schema.TaggedError<StrixNotFoundError>()(
  "StrixNotFoundError",
  {
    operation: Schema.String,
    message: Schema.String,
    resource: Schema.optional(Schema.String),
  },
) {
  get displayMessage(): string {
    const what = this.resource ? ` (${this.resource})` : "";
    return `Not found${what} (${this.operation}): ${this.message}`;
  }
}

/** The Strix API rate limit was exceeded. */
export class RateLimitError extends Schema.TaggedError<RateLimitError>()(
  "RateLimitError",
  {
    operation: Schema.String,
    message: Schema.String,
  },
) {
  get displayMessage(): string {
    return `Rate limited (${this.operation}): ${this.message}. Retry shortly.`;
  }
}

/** A transport-level failure reaching the Strix API. */
export class NetworkError extends Schema.TaggedError<NetworkError>()(
  "NetworkError",
  {
    operation: Schema.String,
    message: Schema.String,
  },
) {
  get displayMessage(): string {
    return `Network error (${this.operation}): ${this.message}`;
  }
}

/** Invalid input rejected by the API or by local pre-flight checks. */
export class ValidationError extends Schema.TaggedError<ValidationError>()(
  "ValidationError",
  {
    operation: Schema.String,
    message: Schema.String,
    field: Schema.optional(Schema.String),
  },
) {
  get displayMessage(): string {
    const where = this.field ? ` [${this.field}]` : "";
    return `Invalid input${where} (${this.operation}): ${this.message}`;
  }
}

/**
 * Honest catch-all for server-side failures that don't fit a more specific mode
 * (5xx, malformed bodies, genuinely unknown). Kept typed rather than letting a
 * raw `unknown` leak into the error channel.
 */
export class StrixApiError extends Schema.TaggedError<StrixApiError>()(
  "StrixApiError",
  {
    operation: Schema.String,
    message: Schema.String,
    status: Schema.optional(Schema.Number),
  },
) {
  get displayMessage(): string {
    const code = this.status ? ` [${this.status}]` : "";
    return `Strix API error${code} (${this.operation}): ${this.message}`;
  }
}

/** The full error channel surfaced by the Strix service. */
export type StrixCliError =
  | StrixAuthError
  | StrixNotFoundError
  | RateLimitError
  | NetworkError
  | ValidationError
  | StrixApiError;

/**
 * Map a non-2xx HTTP response onto the typed error channel. This is the one
 * place status codes are interpreted — keep all response handling routing
 * through here so error handling is never copy-pasted.
 *
 * `detail` is Strix's documented error-body field (`ErrorResponse.detail`).
 */
export const mapHttpError =
  (operation: string) =>
  (status: number, detail: string): StrixCliError => {
    const message = detail || `HTTP ${status}`;
    switch (status) {
      case 400:
      case 422:
        return new ValidationError({ operation, message });
      case 401:
      case 403:
        return new StrixAuthError({ operation, message });
      case 404:
        return new StrixNotFoundError({ operation, message });
      case 429:
        return new RateLimitError({ operation, message });
      default:
        return new StrixApiError({ operation, message, status });
    }
  };

/** Map a thrown transport error (fetch rejection, aborted body) to NetworkError. */
export const mapNetworkError =
  (operation: string) =>
  (cause: unknown): NetworkError =>
    new NetworkError({
      operation,
      message: cause instanceof Error ? cause.message : String(cause),
    });
