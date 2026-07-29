import { Options } from "@effect/cli";
import { Console, Effect, Option, Schema } from "effect";
import { toJson } from "../formatters";

/**
 * Shared building blocks for the command layer.
 *
 * Every command carries `--json` and renders through {@link render}, so the two
 * output modes (human text/CSV vs. stable JSON) stay consistent across the CLI.
 */

/** `--json` flag — present on every command. */
export const jsonOption = Options.boolean("json").pipe(
  Options.withDescription(
    "Emit stable, machine-readable JSON instead of human text/CSV.",
  ),
);

/** An optional string option → `string | undefined` in the handler. */
export const textOpt = (name: string, description: string) =>
  Options.text(name).pipe(Options.withDescription(description), Options.optional);

/** A string option constrained to a fixed set of choices, optional. */
export const choiceOpt = <A extends string>(
  name: string,
  choices: ReadonlyArray<A>,
  description: string,
) =>
  Options.choice(name, choices).pipe(
    Options.withDescription(description),
    Options.optional,
  );

/** An integer option with a default, constrained to 1..1000. */
export const limitOpt = (fallback: number) =>
  Options.integer("limit").pipe(
    Options.withSchema(Schema.Int.pipe(Schema.between(1, 1000))),
    Options.withDescription(`Maximum results, 1-1000 (default ${fallback}).`),
    Options.withDefault(fallback),
  );

export const orUndef = Option.getOrUndefined;

/** Render a result as JSON (`--json`) or via a lazily-built text representation. */
export const render = (
  json: boolean,
  data: unknown,
  text: () => string,
): Effect.Effect<void> => Console.log(json ? toJson(data) : text());
