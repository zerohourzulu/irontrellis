// The ready-made answer to the provider ("always ask") when an older copy of the history is back and another handle of this program
// already knows the later head from the witness: the provider runs the tool itself, so nothing after this answer checks again.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { openLocalOwner } from "@ramex-labs/irontrellis/local";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { resolveAlwaysAsk } from "../dist/index.js";
import { setup, hashCanonical } from "./helpers.mjs";

/**
 * The permission is withdrawn, then the copy from before it is put back and this program is told by another handle's check.
 * `keepSide`: the witness side file beside the history stays as it is.
 */
async function olderCopy(t, keepSide = false) {
  const w = await startFakeWitness({ name: "always-ask", seed: 71 });
  t.after(() => w.close());
  const s = await setup(t, { local: { witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } } });
  const config = { tools: { write: "always_ask" } };
  const options = { backend: s.backend, route: s.route, assertCurrent() {}, effectiveConfig: async () => config, pinnedConfigHash: hashCanonical(config, "sha256"), selectedTools: ["write"], assertAlwaysAsk() {} };
  let n = 0;
  const ask = () => {
    const id = "use" + ++n;
    return resolveAlwaysAsk(options, { id, type: "agent.tool_use", data: { id, name: "write", input: { text: "x" }, evaluated_permission: "ask" } });
  };
  assert.equal((await ask()).event.result, "allow", "guard: the permission counts");
  const files = () => readdirSync(s.dir).filter((f) => f.startsWith("history.jsonl") && !f.includes("owner-") && !f.endsWith("lock")).map((f) => [join(s.dir, f), readFileSync(join(s.dir, f))]);
  const old = files();
  await s.revoke();
  assert.equal((await ask()).reason, "DENY", "guard: withdrawn");
  s.owner.close();
  for (const [path, bytes] of old) if (!keepSide || !path.includes(".witness.json")) writeFileSync(path, bytes, { mode: 0o600 });
  await assert.rejects(async () => openLocalOwner(s.local).checkWitnesses({ force: true }), (e) => e.code === "ROLLBACK_DETECTED", "guard: this program is told");
  return { s, ask };
}

for (const keepSide of [false, true]) test(`resolveAlwaysAsk: a withdrawn permission is not confirmed to the provider from an older copy this program knows to be old${keepSide ? " (the side file kept)" : ""}`, async (t) => {
  const { s, ask } = await olderCopy(t, keepSide), answer = await ask();
  assert.equal(answer.allow, false);
  assert.equal(answer.reason, "INDETERMINATE");
  assert.equal(answer.event.result, "deny");
  assert.equal(s.effects, 0);
});

test("decide: the backend's open handle refuses the older copy too, and says why", async (t) => {
  const { s } = await olderCopy(t), answer = await s.backend.decide(s.call);
  assert.equal(answer.verdict, "INDETERMINATE");
  assert.equal(answer.reason, "ROLLBACK_DETECTED");
});
