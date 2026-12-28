// Two programs with one journal, as at an update: each write waits a short time for the other's; a lock that stays is refused.
import test from "node:test";
import assert from "node:assert/strict";
import { fork, spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { setup } from "./helpers.mjs";

/** Another program takes the lock now and removes it after `hold` ms. It answers when it has the lock. */
async function heldFor(lock, hold) {
  const child = spawn(process.execPath, ["-e", "const f=require('node:fs');f.mkdirSync(process.argv[1]);f.writeSync(1,'held');setTimeout(()=>f.rmdirSync(process.argv[1]),+process.argv[2])", lock, String(hold)], { stdio: ["ignore", "pipe", "inherit"] });
  await once(child.stdout, "data");
}
const settled = (r) => [r.status, r.error?.code, r.error?.detail?.handlerEntered];

test("two programs with one journal: after a second round every call has run once", async (t) => {
  const s = await setup(t), lines = join(s.dir, "lines"), { now, signHash, ...local } = s.local;
  const round = (sets) => Promise.all(sets.map(async (calls) => {
    const child = fork(new URL("./support/journal-caller.mjs", import.meta.url), { stdio: ["ignore", "ignore", "inherit", "ipc"] }), answer = once(child, "message");
    child.send({ local, key: s.key, route: s.route, journalPath: s.options.journalPath, lines, calls });
    return (await answer)[0];
  }));
  const sets = ["a", "b"].map((x) => Array.from({ length: 20 }, (_, i) => ({ ...s.call, callId: x + i, arguments: { text: x + i } })));
  const first = Object.assign({}, ...(await round(sets)));
  assert.deepEqual(Object.values(first).filter((x) => /EEXIST|STORE_BUSY|JOURNAL/.test(x)), [], "no lock stopped a call");
  const open = sets.flat().filter((c) => !first[c.callId].startsWith("CORE_RESULT"));
  const second = (await round([open]))[0];
  assert.deepEqual(Object.values(second).filter((x) => !x.startsWith("CORE_RESULT")), []);
  assert.deepEqual(readFileSync(lines, "utf8").trim().split("\n").sort(), sets.flat().map((c) => c.callId).sort());
});

test("the journal's lock is taken for a moment at the call's start, before the handler and after it: the call goes on", async (t) => {
  let lock;
  const s = await setup(t, {
    options: { assertFence() {}, async awaitFinality(i) { await heldFor(lock, 200); return { status: "FINALIZED", idempotencyKey: i.idempotencyKey, admissionHeadHash: i.admissionHead.hash, fencingToken: "lease-1" }; } },
    mapping: { async execute() { await heldFor(lock, 200); return { ok: true }; } },
  });
  lock = s.options.journalPath + ".lock";
  await heldFor(lock, 200);
  assert.deepEqual(settled(await s.backend.record(s.call)), ["CORE_RESULT", undefined, undefined]);
});

test("a lock left by a stopped program is refused and never taken over; once it is removed, the same call runs", async (t) => {
  const s = await setup(t), lock = s.options.journalPath + ".lock";
  mkdirSync(lock, { mode: 0o700 });
  for (let i = 0; i < 2; i++)
    await assert.rejects(s.backend.record(s.call), (e) => e.code === "JOURNAL_LOCKED" && e.message.includes(lock) && e.message.endsWith("This try started nothing: the same call may be made again"));
  assert.equal(existsSync(lock), true);
  assert.equal(s.effects, 0);
  assert.equal(s.store.state().intentAdmissions.size, 0);
  rmSync(lock, { recursive: true });
  assert.equal((await s.backend.record(s.call)).status, "CORE_RESULT");
  assert.equal(s.effects, 1);
});

test("the lock stays when the handler is due: the handler is not entered, and the answer says so", async (t) => {
  let lock;
  const s = await setup(t, { options: { async awaitFinality(i) { mkdirSync(lock, { mode: 0o700 }); return { status: "FINALIZED", idempotencyKey: i.idempotencyKey, admissionHeadHash: i.admissionHead.hash, fencingToken: "lease-1" }; } } });
  lock = s.options.journalPath + ".lock";
  assert.deepEqual(settled(await s.backend.record(s.call)), ["UNCERTAIN", "JOURNAL_LOCKED", false]);
  assert.equal(s.effects, 0);
});
