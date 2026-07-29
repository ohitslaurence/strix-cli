import { Effect } from "effect";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { envFilePath, parseEnvFile } from "./config";
import { ValidationError } from "./errors";

/**
 * Persistence for the API token in `~/.config/strix/env`, plus detection of
 * where the active token is coming from. The file is treated as CLI-managed
 * key/value storage (written `mode 0600`).
 */

export type TokenSource = "environment" | "file" | "none";

export const sourceLabel = (source: TokenSource): string =>
  source === "environment"
    ? "environment"
    : source === "file"
      ? "~/.config/strix/env"
      : "none";

const readEnvFile = (): Map<string, string> => {
  try {
    return parseEnvFile(readFileSync(envFilePath(), "utf8"));
  } catch {
    return new Map<string, string>();
  }
};

const serialise = (map: ReadonlyMap<string, string>): string =>
  map.size === 0
    ? ""
    : Array.from(map, ([k, v]) => `${k}=${v}`).join("\n") + "\n";

/** Where the active `STRIX_API_TOKEN` resolves from (env wins over the file). */
export const resolveTokenSource: Effect.Effect<TokenSource> = Effect.sync(() => {
  if (process.env["STRIX_API_TOKEN"]) return "environment";
  return readEnvFile().get("STRIX_API_TOKEN") ? "file" : "none";
});

/** Write the token into the env file (preserving other entries). Returns the path. */
export const saveApiToken = (
  token: string,
): Effect.Effect<string, ValidationError> =>
  Effect.try({
    try: () => {
      const path = envFilePath();
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      const map = readEnvFile();
      map.set("STRIX_API_TOKEN", token);
      writeFileSync(path, serialise(map), { mode: 0o600 });
      chmodSync(path, 0o600);
      return path;
    },
    catch: (cause) =>
      new ValidationError({
        operation: "auth login",
        message: cause instanceof Error ? cause.message : String(cause),
      }),
  });

/** Remove the saved token from the env file. Returns whether anything was removed. */
export const clearApiToken: Effect.Effect<boolean, ValidationError> = Effect.try(
  {
    try: () => {
      const map = readEnvFile();
      if (!map.has("STRIX_API_TOKEN")) return false;
      map.delete("STRIX_API_TOKEN");
      writeFileSync(envFilePath(), serialise(map), { mode: 0o600 });
      chmodSync(envFilePath(), 0o600);
      return true;
    },
    catch: (cause) =>
      new ValidationError({
        operation: "auth logout",
        message: cause instanceof Error ? cause.message : String(cause),
      }),
  },
);
