/**
 * f22 step 6 (LAYER-DESIGN-02 §8.1, MR-193): the refusal-site scan, ENFORCING. The scan of this tree must match
 * scripts/refusal-registry.json, the closed table of record: no (code, reason) pair outside it, no computed code outside its
 * named rethrow list, plain "throw new Error" counts at their ratchet, and no refusal text built from a caught error's
 * message outside its listed sites. Each finding names its file:line (scripts/refusal-scan.mjs checkRegistry).
 *   node --test scripts/refusal-scan.test.mjs        (after pnpm install: the scan loads the repo's typescript)
 */
import test from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { checkRegistry, readRegistry, scanRefusals } from "./refusal-scan.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

test("refusal scan (enforcing): the tree matches scripts/refusal-registry.json", { timeout: 600_000 }, (t) => {
  const registry = readRegistry(ROOT);
  const { sites, counts } = scanRefusals({ root: ROOT });
  t.diagnostic("sites " + counts.refusalSites + ", computed " + counts.computed + ", distinct code{reason} pairs " + counts.distinctCodeReasonPairs);
  const findings = checkRegistry(sites, registry);
  assert.deepEqual(findings, [], findings.length + " finding(s)");
});

test("refusal registry: today's ratchet, rethrow list and message-flow list (asserted counts, each with a reason)", () => {
  const registry = readRegistry(ROOT);
  // The plain "throw new Error" ratchet per package (the count may only fall; checkRegistry refuses a rise and asks for the
  // lower number after a fall).
  assert.deepEqual(registry.plainErrors, { core: 119, cli: 2, "mcp-gateway": 17, hooks: 0, witness: 11, "mcp-evidence": 5 });
  const computed = Object.values(registry.computed);
  assert.equal(computed.length, 22, "named computed-code entries");
  // MR-221 L2: + the ops output step's HOST_ALREADY_OWNED refusal object (ops-refusal-output.ts, refused-literal 3 -> 4).
  // MR-513 (Astra 20261210T093011Z finding 2): + the ops start-up refusal without an operator record (ops-refusal-output.ts
  // writeOpsStartRefusal: its relay-form object and its completeRefusal reason, refused-literal 4 -> 5 and done.reason 1 -> 2).
  assert.equal(computed.reduce((n, e) => n + e.count, 0), 31, "computed-code sites");
  const flows = Object.values(registry.messageFlow);
  // M5 (FABLE-REVIEW-01): + the three own-data message reads (refusal-complete.ts x3, snapshot-public-error.ts, cli upgradeFailure).
  assert.equal(flows.length, 8, "listed message-flow entries (MR-193, M5)");
  assert.equal(flows.reduce((n, e) => n + e.count, 0), 11, "listed message-flow sites (MR-193, M5)");
  for (const e of [...computed, ...flows]) assert.ok(typeof e.reason === "string" && e.reason.length > 30 && e.reason !== "TODO", JSON.stringify(e));
  // MR-194: the vault-transit setting checks' closed reasons, registered under their class (a plain Error with no code).
  assert.deepEqual(registry.pairs.core["(Error)"], ["VAULT_ADDRESS_EXTRA", "VAULT_ADDRESS_INVALID", "VAULT_ADDRESS_SCHEME", "VAULT_CA_FILE_INVALID", "VAULT_FIELD_UNKNOWN", "VAULT_KEY_INVALID",
    "VAULT_KEY_VERSION_INVALID", "VAULT_MOUNT_INVALID", "VAULT_NAMESPACE_INVALID", "VAULT_PLAIN_HTTP", "VAULT_TIMEOUT_INVALID", "VAULT_TOKEN_FILE_INVALID", "VAULT_TOKEN_IN_REFERENCE"]);
  const pairs = Object.values(registry.pairs).reduce((n, codes) => n + Object.values(codes).reduce((m, reasons) => m + reasons.length, 0), 0);
  assert.ok(pairs > 800, "pairs listed: " + pairs);
});

test("MR-194: every vault-transit setting reason Core registers has a row in the irontrellis command (input-rows.ts VAULT_ROWS), and no row lacks one (after pnpm -r build)", async () => {
  const { VAULT_ROWS } = await import(new URL("../packages/cli/dist/input-rows.js", import.meta.url).href);
  assert.deepEqual(Object.keys(VAULT_ROWS).sort(), [...readRegistry(ROOT).pairs.core["(Error)"]].sort());
});
