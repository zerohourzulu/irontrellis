/**
 * SPEC-HEAP-SELF-RAISE-05 R8 and 4.3: which irontrellis invocations are writes on an existing history, decided from the parsed
 * arguments alone (before any read or prompt), for the start-up step's plan. Rows 1 and 2 of the spec's table 2.1: one entry per
 * write route, with its condition on the parsed options; the routes equal the write routes the source scan of
 * test/f5-q-heap-routes.test.mjs finds. Row 3 (writing overrides) adds no entry: each of the 19 frozen shapes of the spec's
 * Appendix A, Table A, sits on one of these routes. A writing-override shape that is not in Table A (one added after H10) gives no
 * plan, even on a listed route, so A decides at the check until the list is amended.
 */
import { resolve } from "node:path";
import { flag, str, type Parsed } from "./args.ts";

/** A write route: its CLI command name, and when it writes (a condition on the parsed options; absent: always). */
export type WriteRoute = Readonly<{ command: string; writes?: (p: Parsed) => boolean; historyFrom?: "source" }>;
const route = (command: string, extra: Omit<WriteRoute, "command"> = {}): WriteRoute => Object.freeze({ command, ...extra });
/** Table 2.1 row 1: the routes that write through the shared writer (history.ts openWriter). */
export const SHARED_WRITER_ROUTES: readonly WriteRoute[] = Object.freeze([
  "agent create", "agent terminate", "role create", "appoint", "unappoint", "succession declare", "succeed", "epoch advance", "grant",
  "delegate", "prohibit", "revoke", "owner rotate-key", "owner commit-next-key", "owner export-key-events", "witness add", "witness sync",
  "budget declare", "budget update", "budget close", "checkpoint create", "checkpoint ensure", "counterparty register",
  "counterparty retire", "counterparty rotate",
].map((command) => route(command)));
/** Table 2.1 row 2: the routes with their own check, each with the condition under which it writes (read at H10). */
export const OWN_CHECK_ROUTES: readonly WriteRoute[] = Object.freeze([
  route("verify", { writes: (p) => flag(p, "accept-rollback") }),                // commands.ts:449: the re-pin; a plain verify reads only
  route("repin"),                                                                  // :746: always re-pins
  route("migrate", { writes: (p) => !flag(p, "status"), historyFrom: "source" }), // :806-808: --status reads only; sized from the source
  route("session admit"),                                                          // :1035
  route("owner recover", { writes: (p) => !flag(p, "dry-run") }),                  // :1472
  route("witness remove"),                                                         // :1696: both removals write
  route("anchor"),                                                                 // :1938: every anchor route writes
  route("upgrade", { writes: (p) => !flag(p, "dry-run") }),                        // :2524
  route("dispositions record", { writes: (p) => !flag(p, "dry-run") }),            // dispositions-commands.ts:223-224
  route("dispositions repair"),                                                    // :324
  route("checkpoint cosign"),                                                      // format2.ts:329
  route("authorize", { writes: (p) => flag(p, "record-refusal") }),                // commands.ts:1146
  route("duty activate"), route("duty dispose"), route("duty contest"),            // format2.ts:594, :620, :637
  route("quarantine rotation-batch"), route("repair rotation-batch"),              // commands.ts:726, :719
]);
export const WRITE_ROUTES: readonly WriteRoute[] = Object.freeze([...SHARED_WRITER_ROUTES, ...OWN_CHECK_ROUTES]);
/** The spec's Appendix A, Table A: the 19 frozen writing-override shapes B recognizes (17 history-writing, 2 pin-only). */
export const FROZEN_OVERRIDE_SHAPES: readonly string[] = Object.freeze([
  "migrate --accept-unpinned-source", "migrate --reuse-existing-key", "migrate --no-next-key",
  "witness add --allow-insecure-http", "witness add --allow-offline", "witness remove --accept-loss",
  "owner rotate-key --emergency", "owner rotate-key --reset-policy", "owner commit-next-key --emergency", "owner commit-next-key --reset-policy",
  "owner recover", "owner recover --emergency", "owner recover --reset-policy",
  "counterparty register --allow-key-rebind", "counterparty rotate --allow-key-rebind",
  "anchor --allow-remote", "anchor --allow-public-log",
  "verify --accept-rollback", "repin --accept-rollback",
]);
/** The keys of core's OVERRIDE_HISTORY_PATHS (events.ts): every history-writing override shape. Copied, so that this module loads
 * no core module (Astra-Sec finding 2, AS-2: the start step's plan uses it before the command graph loads);
 * test/heap-b-start-leaf.test.mjs checks the copy against core's table. */
export const HISTORY_OVERRIDE_SHAPES: readonly string[] = Object.freeze([
  "init --reuse-existing-key", "init --no-next-key", "init --no-require-on-open", "init --allow-insecure-http",
  "migrate --reuse-existing-key", "migrate --no-next-key", "migrate --accept-unpinned-source",
  "witness add --allow-insecure-http", "witness add --allow-offline", "witness remove --accept-loss",
  "owner rotate-key --emergency", "owner rotate-key --reset-policy", "owner commit-next-key --emergency",
  "owner commit-next-key --reset-policy", "owner recover", "owner recover --emergency", "owner recover --reset-policy",
  "counterparty register --allow-key-rebind", "counterparty rotate --allow-key-rebind", "anchor --allow-remote",
  "anchor --allow-public-log", "hook init --allow run-shell",
]);
/** The pin-only writing overrides (readOnly false, not history paths; commands.ts:2614, :2631). */
const PIN_WRITING_SHAPES: readonly string[] = Object.freeze(["verify --accept-rollback", "repin --accept-rollback"]);
/** Every writing-override shape this invocation uses, by the override parser's naming (`<command> --<option>`; the command
 * itself for "owner recover"), from the parsed options alone. */
export function writingShapesOf(command: string, p: Parsed): readonly string[] {
  const known = new Set([...HISTORY_OVERRIDE_SHAPES, ...PIN_WRITING_SHAPES]);
  const shapes: string[] = [];
  if (known.has(command)) shapes.push(command);
  for (const [name, value] of p.options) {
    if (value === undefined) continue;
    const shape = value === false ? `${command} --no-${name}` : `${command} --${name}`;
    if (known.has(shape)) shapes.push(shape);
  }
  return Object.freeze(shapes);
}
/** The plan for one parsed invocation: the write's history (absolute) and its route name, or undefined. */
export function planForParsed(command: string, p: Parsed, env: Readonly<Record<string, string | undefined>> = process.env): Readonly<{ historyPath: string; command: string }> | undefined {
  const entry = WRITE_ROUTES.find((r) => r.command === command);
  if (entry === undefined || (entry.writes !== undefined && !entry.writes(p))) return undefined;
  if (writingShapesOf(command, p).some((shape) => !FROZEN_OVERRIDE_SHAPES.includes(shape))) return undefined;
  let named: string | undefined;
  if (entry.historyFrom === "source") named = p.positionals[0];
  else named = str(p, "history") ?? env.IRONTRELLIS_HISTORY;
  if (named === undefined || named === "") return undefined;
  return Object.freeze({ historyPath: resolve(named), command });
}
