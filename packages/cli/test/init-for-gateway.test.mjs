// `init --for gateway` makes a history a gateway can serve; without the switch `init` makes what it always made. Build first (pnpm -r build).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { openHistoryStore, policyEnablesAttemptDuties } from "@ramex-labs/irontrellis";

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
test("init --for gateway: the history's edition is the one a gateway needs; the default and every other value are as before", (t) => {
  const root = mkdtempSync(join(tmpdir(), "it-initfor-")); t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const init = (name, ...more) => spawnSync(process.execPath, [BIN, "--history", join(root, name), "--json", "init", ...more], { encoding: "utf8", timeout: 60_000, env: { ...process.env, HOME: root, USERPROFILE: root } });
  const enabled = (name) => { const store = openHistoryStore(join(root, name), { inspect: true, witness: false }); try { return policyEnablesAttemptDuties(store.state().genesis.adapterPolicyHash); } finally { store.close(); } };
  const made = init("gateway.jsonl", "--for", "gateway"); assert.equal(made.status, 0, made.stderr); assert.equal(enabled("gateway.jsonl"), true); assert.match(made.stdout, /"for": ?"gateway"/);
  const plain = init("plain.jsonl"); assert.equal(plain.status, 0, plain.stderr); assert.equal(enabled("plain.jsonl"), false); assert.doesNotMatch(plain.stdout, /"for"/);
  const other = init("other.jsonl", "--for", "hook"); assert.notEqual(other.status, 0); assert.match(other.stdout + other.stderr, /--for takes one value: gateway/); assert.equal(existsSync(join(root, "other.jsonl")), false);
});
