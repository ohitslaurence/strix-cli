#!/usr/bin/env bun
import { Command } from "@effect/cli";
import { BunContext, BunRuntime } from "@effect/platform-bun";
import { ConfigError, Console, Effect, Layer } from "effect";
import packageJson from "../package.json";
import { Strix } from "./client";
import { ConfigProviderLive } from "./config";
import type { StrixCliError } from "./errors";
import { authCommands } from "./commands/auth";
import { scanCommands } from "./commands/scans";
import { vulnCommands } from "./commands/vulns";

const root = Command.make("strix", {}, () =>
  Console.log(
    "strix — a fast CLI for Strix pentest findings.\nRun `strix --help` to see all commands, or `strix <command> --help` for one.",
  ),
).pipe(
  Command.withDescription(
    "A fast CLI for Strix pentest findings, for humans and AI fixing agents.",
  ),
  Command.withSubcommands([
    ...authCommands,
    ...vulnCommands,
    ...scanCommands,
  ]),
);

const cli = Command.run(root, {
  name: "Strix CLI",
  version: packageJson.version,
});

/** Application services: the Strix client, built from config. */
const MainLayer = Layer.mergeAll(
  Strix.Default.pipe(Layer.provide(ConfigProviderLive)),
  BunContext.layer,
);

/** Print a message to stderr and exit non-zero. Terminal boundary handling. */
const fail = (message: string): Effect.Effect<void> =>
  Console.error(message).pipe(
    Effect.zipRight(
      Effect.sync(() => {
        process.exitCode = 1;
      }),
    ),
  );

const renderFailure = (error: StrixCliError) => fail(error.displayMessage);

// `satisfies` ties this record to every tag in `StrixCliError` — adding a
// new error variant without a handler here breaks the build instead of
// silently falling through uncaught.
const failureHandlers = {
  StrixAuthError: renderFailure,
  StrixNotFoundError: renderFailure,
  RateLimitError: renderFailure,
  NetworkError: renderFailure,
  ValidationError: renderFailure,
  StrixApiError: renderFailure,
} satisfies Record<StrixCliError["_tag"], typeof renderFailure>;

const program = cli(process.argv).pipe(
  Effect.provide(MainLayer),
  // Render our typed failures cleanly; each carries a `displayMessage`.
  Effect.catchTags(failureHandlers),
  // A missing/invalid token surfaces as a ConfigError.
  Effect.catchIf(ConfigError.isConfigError, () =>
    fail(
      "STRIX_API_TOKEN is not set. Create a token in the Strix app under " +
        "Settings > API Access, then run `strix auth login` " +
        "or `export STRIX_API_TOKEN=...`.",
    ),
  ),
);

BunRuntime.runMain(program);
