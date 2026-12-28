// One write with a clock that runs ahead dates the history's last event in the future. The date of a recorded event can't be
// changed, so once the clock is right again checks deny and grants are refused until that date. These rows pin what the
// command line says then: both times, and the way on. The rule itself (A-22.3, A-22.4) is unchanged.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSyncBounded } from "./support/bounded-child.mjs";
import { isolateHome } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";
isolateHome();
const CLI = resolve(dirname(fileURLToPath(import.meta.url)), "../bin/irontrellis.mjs");
const core = await import("@ramex-labs/irontrellis");
const run = (history, args) => spawnSyncBounded(process.execPath, [CLI, "--history", history, ...args], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1" } }, 60_000);
const DAY = 86_400_000;

async function ahead(ms) {
  const history = join(realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-ahead-")))), "history.jsonl"), at = Date.now() + ms;
  let now = Date.now() - 60_000;
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => now, witness: false });
  await owner.createAgent({ id: "bea" });
  await owner.grant({ id: "read", to: "bea", actions: ["read"], resources: ["r"], expiresAt: at + 90 * DAY });
  now = at;
  await owner.createAgent({ id: "cal" });
  await owner.flush(); owner.close();
  return { history, date: new Date(at).toISOString() };
}

test("a last event dated 30 days ahead: a refused grant names both times and the way on, a revocation is written, doctor fails with the date", async () => {
  const { history, date } = await ahead(30 * DAY);
  const doctor = JSON.parse(run(history, ["doctor", "--json", "--offline"]).stdout);
  const row = doctor.findings.find((f) => f.code === "HISTORY_TIME_AHEAD");
  assert.equal(row?.level, "FAIL", JSON.stringify(doctor.findings.map((f) => f.code)));
  assert.ok(row.message.includes(date), row.message);
  assert.match(row.message, /The clock exception can still allow a revocation that reduces authority\. It does not cover lifting a prohibition\./);
  assert.doesNotMatch(row.message, /revocations are still written/);
  assert.match(row.fix, /the recorded date cannot be changed/);
  const grant = run(history, ["grant", "more", "--to", "bea", "--actions", "read", "--resources", "s", "--expires", "+60d"]);
  assert.equal(grant.status, 1, grant.stdout + grant.stderr);
  assert.ok(grant.stderr.startsWith("error: CLOCK_INVALID"), grant.stderr);
  assert.ok(grant.stderr.includes("The last event of this history is dated " + date), grant.stderr);
  assert.match(grant.stderr, /Next: Check the host clock against an independent source\. If it is correct, the recorded date cannot be changed\. Stop external work and wait for that date or reconcile unfinished work before starting a new history\./);
  assert.doesNotMatch(grant.stderr, /correct whichever is wrong/);
  assert.equal(run(history, ["revoke", "read"]).status, 0, "a revocation is still written");
});

test("a last event in the past gives no such finding", async () => {
  const { history } = await ahead(-1);
  assert.equal(JSON.parse(run(history, ["doctor", "--json", "--offline"]).stdout).findings.some((f) => f.code === "HISTORY_TIME_AHEAD"), false);
});
