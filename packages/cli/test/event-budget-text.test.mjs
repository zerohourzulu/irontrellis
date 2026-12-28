/** The refusal of a write that no longer fits the declared event budget: the check, what a new job needs, what still fits. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSyncBounded } from "./support/bounded-child.mjs";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
isolateHome();
const BIN = resolve(fileURLToPath(new URL(".", import.meta.url)), "../bin/irontrellis.mjs");

test("a used-up event budget: the refusal names the check and the 12 slots, and a control event still fits", (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-event-budget-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const run = (...args) => spawnSyncBounded(process.execPath, [BIN, ...args, "--json"], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HISTORY: join(dir, "history.jsonl") } }, 60_000);
  assert.equal(run("init", "--max-events", "6").status, 0);
  assert.equal(run("agent", "create", "ann").status, 0);
  const key = join(dir, "ann.key"), admitted = run("session", "admit", "s:ann", "--agent", "ann", "--epoch", "1", "--key", "k:ann", "--expires", "2030-01-01T00:00:00Z", "--new-key", key);
  assert.equal(admitted.status, 0, admitted.stdout + admitted.stderr);
  // A recorded refusal counts against the budget; the owner's control events of format 2 do not.
  let refused;
  for (let i = 0; refused === undefined && i < 8; i += 1) refused = JSON.parse(run("authorize", "--actor", "ann", "--action", "pay", "--resource", "invoice:" + i, "--record-refusal", "--session", "s:ann", "--session-key", key).stdout).error;
  assert.equal(refused?.code, "CAPACITY_CONTROL_ONLY", JSON.stringify(refused));
  assert.match(refused.message, /nothing was recorded\. Revocations, terminations and lifecycle records of declared jobs still fit the event budget, in format 2 every control event\. Other limits still apply\./);
  assert.match(refused.nextStep, /^The owner checks irontrellis capacity --json: canDeclareJob says whether a new job fits \(it needs 12 free event slots\)\./);
  assert.equal(JSON.parse(run("capacity").stdout).canDeclareJob, false, "the field the step names");
  const ended = run("epoch", "advance", "ann", "--from", "1", "--to", "2"); assert.equal(ended.status, 0, "a control event of format 2 still fits: " + ended.stdout + ended.stderr);
});
