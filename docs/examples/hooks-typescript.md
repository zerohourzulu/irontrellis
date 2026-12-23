# Updating a TypeScript hook adapter

This example is for developers who implement the `Protocol` interface in `@ramex-labs/irontrellis-hooks`. For installation and host settings, see the [Hooks guide](../../packages/hooks/README.md).

Starting with 1.0.0-rc.4, implement `sessionIdOf(payload)` alongside `parse`. Both methods must select the same host session ID. Return `undefined` from `sessionIdOf` when there is no ID. The built-in adapters already provide this method.

Claude Code and Codex use `session_id`. Cursor prefers `conversation_id` and falls back to `session_id`. This example uses the built-in Cursor parser and shows how to supply its selector when your adapter also needs to compile against 1.0.0-rc.3.2.

Save the example as `adapter.mts` in a project that uses the Hooks package. For type checking, install `typescript` and `@types/node` as development dependencies. If your `tsconfig.json` sets `compilerOptions.types`, add `"node"` to the list so TypeScript can resolve names such as `Buffer`.

```ts
import { cursor, type Protocol } from "@ramex-labs/irontrellis-hooks";

function nonempty(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function sessionIdOf(payload: Readonly<Record<string, unknown>>): string | undefined {
  return nonempty(payload["conversation_id"]) ?? nonempty(payload["session_id"]);
}

const adapter = { ...cursor, sessionIdOf };
export const protocol: Protocol = adapter;
```

Assign the object to a variable first. The earlier `Protocol` type can reject an extra property on an object literal assigned directly to it. This example creates a local adapter. It leaves the installed hook and its built-in adapters unchanged.

If your code uses `HOOK_WRAPPER`, accept a `string` instead of requiring the exact string literal from the earlier release.
