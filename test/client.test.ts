import { describe, expect, test } from "bun:test";
import { Effect } from "effect";
import { matchesRepoFilter, parseResponse } from "../src/client";
import { LooseRecordSchema, OrgSchema } from "../src/schemas";

describe("parseResponse", () => {
  test("decodes a valid body against its schema", async () => {
    const res = new Response(JSON.stringify({ id: "o1", name: "Acme" }), {
      status: 200,
    });
    const result = await Effect.runPromise(parseResponse("op", res, OrgSchema));
    expect(result).toEqual({ id: "o1", name: "Acme" });
  });

  test("wrong shape rejects with a StrixApiError", async () => {
    const res = new Response(JSON.stringify({ id: 1 }), { status: 200 });
    const err = await Effect.runPromise(Effect.flip(parseResponse("op", res, OrgSchema)));
    expect(err._tag).toBe("StrixApiError");
    expect(err.message).toBe("Response did not match the expected shape.");
  });

  test("empty body against a struct schema fails to decode", async () => {
    const res = new Response("", { status: 200 });
    const err = await Effect.runPromise(Effect.flip(parseResponse("op", res, OrgSchema)));
    expect(err._tag).toBe("StrixApiError");
    expect(err.message).toBe("Response did not match the expected shape.");
  });

  test("empty body against LooseRecordSchema succeeds with {}", async () => {
    const res = new Response("", { status: 200 });
    const result = await Effect.runPromise(parseResponse("op", res, LooseRecordSchema));
    expect(result).toEqual({});
  });

  test("non-2xx with a JSON detail carries the detail message", async () => {
    const res = new Response(JSON.stringify({ detail: "not authorized" }), {
      status: 401,
    });
    const err = await Effect.runPromise(Effect.flip(parseResponse("op", res, OrgSchema)));
    expect(err._tag).toBe("StrixAuthError");
    expect(err.message).toBe("not authorized");
  });

  test("non-2xx with an HTML body does not leak the body", async () => {
    const html = "<html><body>Cloudflare error 1234 - blocked by WAF rule XYZ</body></html>";
    const res = new Response(html, { status: 502 });
    const err = await Effect.runPromise(Effect.flip(parseResponse("op", res, OrgSchema)));
    expect(err._tag).toBe("StrixApiError");
    expect(err.message).toBe("HTTP 502");
    expect(err.message).not.toContain("Cloudflare");
  });
});

describe("matchesRepoFilter with empty arrays", () => {
  test("empty include/exclude arrays keep everything (the Options.repeated production path)", () => {
    expect(matchesRepoFilter("acme/api", [], [])).toBe(true);
    expect(matchesRepoFilter(null, [], [])).toBe(true);
    expect(matchesRepoFilter("https://staging.acme.dev", [], [])).toBe(true);
  });
});
