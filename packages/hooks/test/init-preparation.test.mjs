import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { claudeCode, init } from "../dist/index.js";

const lastDate = 8_640_000_000_000_000;

function options(t) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-prep-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "app");
  mkdirSync(project, { mode: 0o700 });
  return {
    protocol: claudeCode, project, history: undefined, stateHome: join(root, "state"),
    owner: undefined, controller: undefined, agentId: undefined, roleId: undefined,
    allow: ["write-file"], expiresAt: lastDate, force: false, acceptSameUserRisk: false, now: Date.now,
  };
}

test("library init checks the grant time before creating any state", async t => {
  const input = options(t);
  for (const expiresAt of [lastDate + 1, Number.MAX_SAFE_INTEGER]) {
    await assert.rejects(init({ ...input, expiresAt }), RangeError);
  }
  for (const expiresAt of [1.5, -1, -0, NaN, Infinity]) {
    await assert.rejects(init({ ...input, expiresAt }), { code: "INVALID_INPUT" });
  }
  assert.equal(existsSync(input.stateHome), false);
  assert.deepEqual(readdirSync(input.project), []);
});

test("library init checks the supplied identifiers and actions before creating a history", async t => {
  const input = options(t);
  const long = "a".repeat(129), wide = "界".repeat(86);
  for (const changes of [{ agentId: long }, { roleId: long }]) {
    await assert.rejects(init({ ...input, ...changes }), { code: "CONFIG_INVALID" });
  }
  for (const changes of [{ owner: long }, { controller: long }, { agentId: wide }, { roleId: wide },
    { allow: [""] }, { allow: [long] }, { allow: [wide] }]) {
    await assert.rejects(init({ ...input, ...changes }), { code: "INVALID_INPUT" });
  }
  assert.equal(existsSync(input.stateHome), false);
  assert.deepEqual(readdirSync(input.project), []);
});

test("library init records and reports the last representable instant", async t => {
  const input = options(t);
  const action = "é".repeat(128);
  const result = await init({ ...input, allow: [action, action] });
  assert.ok(result.steps.some(s => s.includes(new Date(lastDate).toISOString())));
  const db = openHistoryStore(result.history, { inspect: true, witness: false });
  try {
    const { constraints } = db.state().authorities.get(result.grant).grant;
    assert.equal(constraints.expiresAt, lastDate);
    assert.deepEqual(constraints.actions, [action]);
    assert.deepEqual(constraints.resources, ["repo:" + input.project]);
  } finally { db.close(); }
});

test("init ignores unused expiry and leaves an existing history intact on a date error", async t => {
  const input = options(t);
  const expiresAt = lastDate + 1;
  const result = await init({ ...input, allow: [], expiresAt });
  assert.equal(result.grant, undefined);
  const before = readFileSync(result.history);
  const other = join(input.project, "other");
  mkdirSync(other);
  await assert.rejects(init({ ...input, project: other, agentId: "another-agent", history: result.history, expiresAt }), RangeError);
  assert.deepEqual(readFileSync(result.history), before);
  assert.deepEqual(readdirSync(other), []);
});
