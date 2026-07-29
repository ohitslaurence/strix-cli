import { Command, Options, Prompt } from "@effect/cli";
import { Console, Effect, Redacted } from "effect";
import {
  clearApiToken,
  resolveTokenSource,
  saveApiToken,
  sourceLabel,
} from "../auth";
import { Strix, verifyApiToken } from "../client";
import { ValidationError } from "../errors";
import { jsonOption, orUndef, render } from "./common";

const login = Command.make(
  "login",
  {
    json: jsonOption,
    token: Options.redacted("token").pipe(
      Options.withDescription(
        "API token, to skip the interactive prompt. Prefer STRIX_API_TOKEN in CI — flags leak into shell history and process listings.",
      ),
      Options.optional,
    ),
  },
  ({ json, token }) =>
    Effect.gen(function* () {
      const provided = orUndef(token);
      const entered = Redacted.value(
        provided ??
          (yield* Prompt.run(
            Prompt.password({ message: "Strix API token (input hidden):" }),
          )),
      );
      const apiToken = entered.trim();
      if (apiToken.length === 0) {
        return yield* Effect.fail(
          new ValidationError({
            operation: "auth login",
            message: "No API token provided.",
          }),
        );
      }
      const org = yield* verifyApiToken(apiToken);
      const path = yield* saveApiToken(apiToken);
      yield* render(json, { status: "logged-in", org, path }, () =>
        `Authenticated to ${org.name}.\nToken saved to ${path}.`,
      );
    }),
).pipe(
  Command.withDescription(
    "Verify a Strix API token and save it to ~/.config/strix/env.",
  ),
);

const status = Command.make("status", { json: jsonOption }, ({ json }) =>
  Effect.gen(function* () {
    const source = yield* resolveTokenSource;
    if (source === "none") {
      yield* render(json, { authenticated: false }, () =>
        "Not authenticated. Run `strix auth login`.",
      );
      return yield* Effect.sync(() => {
        process.exitCode = 1;
      });
    }
    const strix = yield* Strix;
    const org = yield* strix.whoami();
    yield* render(json, { authenticated: true, source, org }, () =>
      `Authenticated to ${org.name} (token from ${sourceLabel(source)}).`,
    );
  }),
).pipe(Command.withDescription("Show whether a working API token is configured."));

const logout = Command.make("logout", { json: jsonOption }, ({ json }) =>
  Effect.gen(function* () {
    const removed = yield* clearApiToken;
    const envVarStillSet = process.env["STRIX_API_TOKEN"] !== undefined;
    yield* render(json, { removed, envVarStillSet }, () => {
      const lines = [
        removed
          ? "Removed the saved API token from ~/.config/strix/env."
          : "No saved API token to remove.",
      ];
      if (envVarStillSet)
        lines.push("Note: STRIX_API_TOKEN is still set in your environment.");
      return lines.join("\n");
    });
  }),
).pipe(Command.withDescription("Remove the saved API token."));

const auth = Command.make("auth", {}, () =>
  Console.log(
    "Run `strix auth login`, `strix auth status`, or `strix auth logout`.",
  ),
).pipe(
  Command.withDescription("Manage authentication."),
  Command.withSubcommands([login, status, logout]),
);

export const authCommands = [auth] as const;
