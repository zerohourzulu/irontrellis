#!/usr/bin/env node
/**
 * `irontrellis-mcp-ops <command> [options]`: the entry. Its only static import is the start module
 * (ops-cli-young-generation.ts): D15(c)'s young-generation re-exec, then SPEC-HEAP-SELF-RAISE-05's heap step, both before
 * anything of the command is loaded or any input read. The command (ops-main.ts) is loaded afterwards, by dynamic import.
 * Astra-Sec finding 2 (AS-2), carried to this entry: when the start module was the command's first static import, its top-level
 * await on the plan let every other module of the command evaluate while the step waited, with the restart marker still set
 * in the restarted image, and in full in the image the step then replaced.
 */
import { startOps } from "./ops-cli-young-generation.ts";

await startOps(process.argv);
// MR-470: irontrellis-mcp-ops is only ever a command a person runs (ops-main.ts: relay-*, inspect, revoke, snapshot, verify,
// recover-*, pack, reconcile-fenced; it has no MCP server mode), so it declares itself the operator's, at its entry, before any
// policy read. The gateway's MCP server (dist/cli.js) declares nothing: an agent host starts it under the agent's account.
(await import("@ramex-labs/irontrellis")).setWitnessPolicyReader("operator");
(await import("./operator-output.ts")).startOperatorOutput(); // Core's lines for the operator, such as an owner key change that a revoke settled first
await import("./ops-main.ts");
