// A refusal whose write fails within the budget because the history cannot take it just then (a held writer lock, a
// moved head, a file that cannot be opened or appended) is spooled for the next drain, like a write past the budget,
// instead of being lost. Any other failure is thrown as before and never spooled.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { boundedRefusal, refusalSpoolPathFor, REFUSAL_SPOOL_VERSION } = core;

const entry = (n) => Object.freeze({ version: REFUSAL_SPOOL_VERSION, refusalId: `refusal:test:${n}`, attemptedAt: 1000 + n, request: { actorId: "bea", action: "run-shell", resource: "repo:x" } });
const failing = (code) => Promise.reject(Object.assign(new Error(`write failed: ${code}`), { code }));
const spooled = (history) => (existsSync(refusalSpoolPathFor(history)) ? readFileSync(refusalSpoolPathFor(history), "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);

test("boundedRefusal: a write that fails for availability (STORE_BUSY, HISTORY_CONFLICT, READ_UNAVAILABLE, WRITE_UNCONFIRMED) is SPOOLED, not lost", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-spool-fail-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  const codes = ["STORE_BUSY", "HISTORY_CONFLICT", "READ_UNAVAILABLE", "WRITE_UNCONFIRMED"];
  for (const [n, code] of codes.entries()) {
    const result = await boundedRefusal(history, failing(code), entry(n), 250);
    assert.deepEqual(result, { recorded: false, reason: "SPOOLED" }, code);
  }
  assert.deepEqual(spooled(history).map((e) => e.refusalId), codes.map((_c, n) => `refusal:test:${n}`), "each entry is in the spool, in order");
});

test("boundedRefusal: any other failure is thrown as before and nothing is spooled", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-spool-fail-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  for (const code of ["REFUSAL_NOT_REPRODUCED", "SESSION_NOT_CURRENT", undefined]) {
    await assert.rejects(boundedRefusal(history, code === undefined ? Promise.reject(new Error("no code")) : failing(code), entry(9), 250), (e) => e.code === code);
  }
  assert.equal(existsSync(refusalSpoolPathFor(history)), false);
});

test("boundedRefusal: an availability failure with a spool that cannot be written either is RECORD_DEADLINE; a write that lands is returned as is", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-spool-fail-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const unwritable = join(dir, "missing-dir", "history.jsonl");
  assert.deepEqual(await boundedRefusal(unwritable, failing("STORE_BUSY"), entry(1), 250), { recorded: false, reason: "RECORD_DEADLINE" });
  const landed = Object.freeze({ recorded: true, refusalId: "refusal:test:2" });
  assert.equal(await boundedRefusal(join(dir, "h.jsonl"), Promise.resolve(landed), entry(2), 250), landed);
  assert.equal(existsSync(refusalSpoolPathFor(join(dir, "h.jsonl"))), false);
});
