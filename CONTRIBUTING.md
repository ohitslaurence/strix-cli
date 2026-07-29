# Contributing

Thanks for considering it. This is a small, focused tool — small, focused PRs
fit it best.

1. Requires [Bun](https://bun.sh). `bun install` to set up.
2. Make your change. The developer guide — architecture, how to add a command
   end-to-end, and the Effect house rules — is [AGENTS.md](./AGENTS.md).
3. Verify before pushing:

   ```bash
   bun run typecheck && bun run lint && bun test
   ```

4. Use conventional, scoped commit messages (`fix(resolve): …`, `docs: …`).

CI runs the same four gates (plus a build) on every PR.
