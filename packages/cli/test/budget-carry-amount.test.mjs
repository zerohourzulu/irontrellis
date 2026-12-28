// Only an unused amount rolls over into the next period (SPEC §9.5); unused calls don't. The command took --carry-unused for a
// budget that only counts calls and said "unused rolls over", but nothing did.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isolateHome } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";
isolateHome();
const { run } = await import("./support/cosign-fixture.mjs");
const core = await import("@ramex-labs/irontrellis");
const DAY = 86_400_000;

test("a budget that only counts calls: --carry-unused is refused with the reason, and one declared before is shown with 'calls don't roll over'", async () => {
  const history = join(realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-carry-")))), "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false });
  const earlier = (id, caps) => owner.declareBudget({ budgetId: id, subjects: { actorIds: null, roleIds: null, actions: null, resources: null }, metric: null,
    period: { kind: "FIXED_WINDOW", lengthMs: DAY, originMs: 0, carryUnused: true, carryCap: "5" }, amountCap: null, countCap: null, perOperationCap: null, notBefore: null, expiresAt: null, ...caps });
  await earlier("calls", { countCap: 10 });
  await earlier("both", { amountCap: "100", countCap: 10 });
  await earlier("amount", { amountCap: "100" });
  await owner.flush(); owner.close();
  const cli = (...args) => run(["--history", history, ...args], false);
  const window = ["--period-ms", String(DAY), "--carry-unused", "--carry-cap", "5"];
  const refused = cli("budget", "declare", "reads-day", "--count-cap", "10", ...window);
  assert.equal(refused.code, 1, refused.stdout + refused.stderr);
  assert.match(refused.stderr, /--carry-unused needs --amount-cap: only an unused amount rolls over into the next period, unused calls don't/);
  assert.equal(cli("budget", "declare", "spend-day", "--amount-cap", "100", ...window).code, 0);
  const shown = (id) => { const r = cli("budget", "show", id); assert.equal(r.code, 0, r.stderr); return r.stdout; };
  assert.match(shown("calls"), /calls don't roll over/);
  assert.doesNotMatch(shown("calls"), /unused rolls over/);
  assert.match(shown("both"), /unused rolls over, up to 5 \(calls don't roll over\)/);
  assert.match(shown("amount"), /unused rolls over, up to 5(?! \()/);
});
