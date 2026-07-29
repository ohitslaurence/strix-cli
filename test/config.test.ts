import { describe, expect, test } from "bun:test";
import { matchesRepoFilter } from "../src/client";
import { parseEnvFile } from "../src/config";
import { mapHttpError } from "../src/errors";

describe("matchesRepoFilter", () => {
  test("no filters → keep everything", () => {
    expect(matchesRepoFilter("acme/api")).toBe(true);
    expect(matchesRepoFilter(null)).toBe(true);
  });

  test("include keeps only matches (case-insensitive, substring)", () => {
    expect(matchesRepoFilter("acme/api", ["api"])).toBe(true);
    expect(matchesRepoFilter("https://github.com/acme/api", ["API"])).toBe(true);
    expect(matchesRepoFilter("acme/legacy", ["api"])).toBe(false);
    expect(matchesRepoFilter(null, ["api"])).toBe(false);
  });

  test("include matches URL hosts too (blackbox targets)", () => {
    expect(matchesRepoFilter("https://staging.acme.dev", ["staging"])).toBe(true);
  });

  test("exclude drops matches and wins over include", () => {
    expect(matchesRepoFilter("acme/legacy", undefined, ["legacy"])).toBe(false);
    expect(matchesRepoFilter("https://staging.acme.dev", undefined, ["staging"])).toBe(false);
    // exclude beats include when both hit
    expect(matchesRepoFilter("acme/legacy", ["legacy"], ["legacy"])).toBe(false);
  });

  test("multiple values are OR'd", () => {
    expect(matchesRepoFilter("acme/api", ["api", "web"])).toBe(true);
    expect(
      matchesRepoFilter("https://staging.acme.dev, https://legacy.acme.dev", undefined, ["staging", "legacy"]),
    ).toBe(false);
  });
});

describe("parseEnvFile", () => {
  test("parses KEY=value, export, quotes, and skips comments", () => {
    const map = parseEnvFile(
      [
        "# a comment",
        "STRIX_API_TOKEN=strix_plain",
        'export OTHER="quoted value"',
        "SINGLE='single'",
        "",
        "NO_EQUALS_LINE",
      ].join("\n"),
    );
    expect(map.get("STRIX_API_TOKEN")).toBe("strix_plain");
    expect(map.get("OTHER")).toBe("quoted value");
    expect(map.get("SINGLE")).toBe("single");
    expect(map.has("NO_EQUALS_LINE")).toBe(false);
  });
});

describe("mapHttpError", () => {
  const at = mapHttpError("op");
  test("401/403 → auth", () => {
    expect(at(401, "nope")._tag).toBe("StrixAuthError");
    expect(at(403, "nope")._tag).toBe("StrixAuthError");
  });
  test("404 → not found", () => {
    expect(at(404, "gone")._tag).toBe("StrixNotFoundError");
  });
  test("400/422 → validation", () => {
    expect(at(400, "bad")._tag).toBe("ValidationError");
    expect(at(422, "bad")._tag).toBe("ValidationError");
  });
  test("429 → rate limit", () => {
    expect(at(429, "slow down")._tag).toBe("RateLimitError");
  });
  test("500 → api error carrying status", () => {
    const e = at(500, "boom");
    expect(e._tag).toBe("StrixApiError");
    expect(e.displayMessage).toContain("[500]");
  });
});
