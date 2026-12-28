// The doctor's comparison with the head the bound witness holds, and a prepared owner key rotation. A rotation stopped after the
// witness recorded it and before the file holds it is expected: irontrellis verify accepts it and witness sync completes it, so
// the doctor must not call the file an older copy (the Builder's finding on Linux, 25 December 2026, against 90ccf23a; the first
// row is the Builder's probe doctor-pending-rotation-01 with checks). Any other head the file lacks still fails.
// The witness is the core's in-test fake. Build first (pnpm build).
import assert from "node:assert/strict";
import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { afterEach } from "node:test";
import { fileURLToPath } from "node:url";
import * as core from "@ramex-labs/irontrellis";
import { setRotationFaultForTests } from "@ramex-labs/irontrellis/test-seams";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { runBounded } from "./support/bounded-child.mjs";
import { isolateHome } from "./support/home-env.mjs";
isolateHome();
afterEach(() => { setRotationFaultForTests(undefined); });
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const run = (args, history) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", IRONTRELLIS_HISTORY: history } });
const doctor = async (history) => {
  const r = await run(["doctor", history, "--json"], history), v = JSON.parse(r.stdout);
  const witness = v.findings.filter((f) => f.area === "witness" || f.level === "FAIL");
  return { code: r.code, find: (code) => witness.find((f) => f.code === code), text: "exit " + r.code + "; " + witness.map((f) => f.level + " " + f.code + " | " + f.message + " | FIX " + f.fix).join(" ## ") };
};
const setup = async (t, seed) => {
  const dir = mkdtempSync(join(tmpdir(), "doc-pend-")); t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const own = join(dir, "own"); mkdirSync(own, { mode: 0o700 });
  const history = join(own, "history.jsonl"), witness = await startFakeWitness({ name: "doc-pend-" + seed, seed }); t.after(() => witness.close());
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "ops", now: Date.now, nextKey: false,
    witness: { mode: "sync", witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }] } });
  await owner.flush();
  return { dir, own, history, witness, owner };
};
/** A key rotation that stops after the witness took it and before the file holds it. */
const stopRotation = async (owner) => {
  try {
    setRotationFaultForTests("after-delivery");
    const disposition = { intentId: "9".repeat(32), path: "owner commit-next-key --reset-policy", reason: "scheduled renewal", noticeId: "fixture/1", noticeSha256: "0x" + "b".repeat(64),
      intentAt: Date.now(), operator: { osUser: "ops", uid: 501, host: "fixture" } };
    await assert.rejects(owner.withDisposition(disposition, () => owner.commitNextKey({ resetPolicy: true })), /after-delivery/);
  } finally { owner.close(); setRotationFaultForTests(undefined); }
};
const out = (r) => String(r.stdout + r.stderr);

test("a key rotation stopped after the witness took it is no older copy: verify accepts, the doctor says ROTATION_PENDING only, witness sync completes it, the doctor is clear", async (t) => {
  const { history, owner } = await setup(t, 911);
  await stopRotation(owner);
  const verify1 = await run(["verify"], history);
  assert.equal(verify1.code, 0, "verify accepts the prepared rotation\n" + out(verify1));
  const first = await doctor(history);
  t.diagnostic("prepared rotation: " + first.text);
  assert.equal(first.find("WITNESS_HOLDS_ANOTHER_HEAD"), undefined, "a prepared rotation is no older copy\n" + first.text);
  assert.equal(first.find("WITNESS_HEAD_NOT_COMPARED"), undefined, first.text);
  assert.equal(first.find("ROTATION_PENDING")?.level, "WARN", first.text);
  assert.match(first.find("ROTATION_PENDING").fix, /^run irontrellis witness sync while the witnesses answer, .*; do not start another rotation$/);
  assert.equal(first.find("WITNESS_REACHABLE")?.level, "OK", first.text);
  assert.equal(first.code, 0, first.text);
  const sync = await run(["witness", "sync"], history);
  assert.equal(sync.code, 0, "witness sync completes the rotation\n" + out(sync));
  assert.match(out(sync), /SYNCED/);
  const verify2 = await run(["verify"], history);
  assert.equal(verify2.code, 0, out(verify2));
  const second = await doctor(history);
  t.diagnostic("after witness sync: " + second.text);
  assert.equal(second.code, 0, second.text);
  assert.equal(second.find("ROTATION_PENDING"), undefined, second.text);
  assert.equal(second.find("WITNESS_HOLDS_ANOTHER_HEAD"), undefined, second.text);
  assert.equal(second.find("WITNESS_REACHABLE")?.level, "OK", second.text);
});

test("a prepared rotation AND a witness head that is not that rotation's: still FAIL WITNESS_HOLDS_ANOTHER_HEAD", async (t) => {
  const { dir, own, history, owner } = await setup(t, 913);
  await stopRotation(owner);
  // The copy keeps the prepared rotation; the live history completes it and goes one owner write further.
  const copy = join(dir, "copy"), copied = join(copy, "history.jsonl");
  cpSync(own, copy, { recursive: true });
  const sync = await run(["witness", "sync"], history);
  assert.equal(sync.code, 0, out(sync));
  const more = await run(["agent", "create", "bea"], history);
  assert.equal(more.code, 0, out(more));
  const live = await doctor(history);
  assert.equal(live.find("WITNESS_HOLDS_ANOTHER_HEAD"), undefined, live.text);
  const verify = await run(["verify"], copied);
  assert.equal(verify.code, 1, "the product refuses the copy\n" + out(verify));
  assert.match(out(verify), /ROLLBACK/);
  const d = await doctor(copied);
  t.diagnostic("prepared rotation, witness further on: " + d.text);
  assert.equal(d.find("ROTATION_PENDING")?.level, "WARN", "the copy does hold a prepared rotation\n" + d.text);
  assert.equal(d.find("WITNESS_HOLDS_ANOTHER_HEAD")?.level, "FAIL", d.text);
  assert.equal(d.code, 1, d.text);
});

test("the witness says who it is and drops the second question: unreachable, and not called reachable in the same report", async (t) => {
  const { history, witness, owner } = await setup(t, 912); owner.close();
  witness.dropRequests(/^GET \/v1\/histories/, 9);
  const d = await doctor(history);
  t.diagnostic("second question dropped: " + d.text);
  assert.equal(d.find("WITNESS_UNREACHABLE")?.level, "WARN", d.text);
  assert.equal(d.find("WITNESS_REACHABLE"), undefined, d.text);
  assert.equal(d.find("WITNESS_HOLDS_ANOTHER_HEAD"), undefined, d.text);
});
