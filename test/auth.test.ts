import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { Effect } from "effect";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { clearApiToken, saveApiToken } from "../src/auth";
import { envFilePath, parseEnvFile } from "../src/config";

/**
 * Sandboxes token persistence under a fresh XDG_CONFIG_HOME per test so we
 * never touch the real `~/.config/strix/env`.
 */

const DUMMY_TOKEN = "strix_testvalue";

let originalXdgConfigHome: string | undefined;
let tempDir: string;

beforeEach(() => {
  originalXdgConfigHome = process.env["XDG_CONFIG_HOME"];
  tempDir = mkdtempSync(join(tmpdir(), "strix-test-"));
  process.env["XDG_CONFIG_HOME"] = tempDir;
});

afterEach(() => {
  if (originalXdgConfigHome === undefined) {
    delete process.env["XDG_CONFIG_HOME"];
  } else {
    process.env["XDG_CONFIG_HOME"] = originalXdgConfigHome;
  }
  rmSync(tempDir, { recursive: true, force: true });
});

describe("saveApiToken", () => {
  test("fresh save creates the file with mode 0600 and parent dir mode 0700", () => {
    const path = Effect.runSync(saveApiToken(DUMMY_TOKEN));
    expect(path).toBe(envFilePath());

    const map = parseEnvFile(readFileSync(path, "utf8"));
    expect(map.get("STRIX_API_TOKEN")).toBe(DUMMY_TOKEN);

    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(statSync(dirname(path)).mode & 0o777).toBe(0o700);
  });

  test("pre-existing loose-permission file is tightened to 0600 and preserves other keys", () => {
    const path = envFilePath();
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, "OTHER=1\n", { mode: 0o644 });
    expect(statSync(path).mode & 0o777).toBe(0o644);

    Effect.runSync(saveApiToken(DUMMY_TOKEN));

    expect(statSync(path).mode & 0o777).toBe(0o600);
    const map = parseEnvFile(readFileSync(path, "utf8"));
    expect(map.get("OTHER")).toBe("1");
    expect(map.get("STRIX_API_TOKEN")).toBe(DUMMY_TOKEN);
  });
});

describe("clearApiToken", () => {
  test("removes the token, preserves other keys, keeps mode 0600, and reports whether it removed anything", () => {
    const path = Effect.runSync(saveApiToken(DUMMY_TOKEN));
    writeFileSync(path, `STRIX_API_TOKEN=${DUMMY_TOKEN}\nOTHER=1\n`, {
      mode: 0o600,
    });

    const removed = Effect.runSync(clearApiToken);
    expect(removed).toBe(true);

    const map = parseEnvFile(readFileSync(path, "utf8"));
    expect(map.has("STRIX_API_TOKEN")).toBe(false);
    expect(map.get("OTHER")).toBe("1");
    expect(statSync(path).mode & 0o777).toBe(0o600);

    const removedAgain = Effect.runSync(clearApiToken);
    expect(removedAgain).toBe(false);
  });
});
