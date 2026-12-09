// The deadline comes first (cosign.ts deadlineFirst). The core refuses a disclosure, an approval or a commit once the
// attempt's deadline has passed (CONTROL_AUTHORIZATION_INVALID) and reads the clock itself, so near the deadline, or on a
// slow machine, its refusal could come before the command's own clock reported COSIGN_TIMEOUT. Found by the gate1 pre-run
// gateH4 (23 Nov): override matrix "anchor --allow-remote / c" and "witness add --allow-insecure-http / c", --cosign-timeout
// 2s, got CONTROL_AUTHORIZATION_INVALID ("Invalid anchor attempt, deadline or override sequence.", "Witness disclosure
// approval expired.") where COSIGN_TIMEOUT is the contract. These cases move the clock past the deadline on purpose, at
// each place the core reads it, so the old order fails every time, not only under load.
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { serve, pemOf } from "./support/rekor-fixture.mjs";
import { fakeRekorV2 } from "../../core/test/helpers/fake-rekor.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { nthPrepared, preparedFiles, start, twoOfTwo } from "./support/cosign-fixture.mjs";

const core = await import("@ramex-labs/irontrellis");
const { main } = await import("../dist/cli.js");
const { deadlineFirst } = await import("../dist/cosign.js");
const { OVERRIDE_PLAN } = await import("#test-seams");
const reason = "Owners reviewed this change and its disposition";
const majority = { threshold: 2 };
const realNow = Date.now.bind(Date);
const LATER = 10 * 60 * 1000;

const cli = async (args) => {
  let stdout = "", stderr = "";
  const code = await main([...args, "--json"], { stdout: (s) => { stdout += s; }, stderr: (s) => { stderr += s; } });
  let value; try { value = JSON.parse(stdout); } catch { value = undefined; }
  return { code, value, text: stdout + stderr };
};
/** Date.now() from here on reads `offset()` ms ahead of the real clock (restored when the test ends). */
const movableClock = (t) => {
  let ahead = 0;
  t.mock.method(Date, "now", () => realNow() + ahead);
  return (ms) => { ahead = ms; };
};
const posts = (target) => target.requests.filter((q) => (q.init?.method ?? "GET") === "POST");
const entries = (dir) => readdirSync(dir).filter((n) => n.endsWith(".entry.json"));
// f22 step 6 (STEP45 §6.9, MR-193): context.refusal names the core refusal by its closed code; Core's sentence ("... deadline ...",
// "... expired") no longer leaves. Each case still passes the kind it expects, so the row stays readable.
// MR-194: context.timeoutReason says whose step it is: the requester's (DEADLINE_PASSED, prepare again with a new deadline)
// or a co-signer's (REQUEST_EXPIRED, ask the requester to prepare it again); the next step follows it.
const expectDeadline = (r, _kind, timeoutReason = "DEADLINE_PASSED") => {
  assert.equal(r.code, 1, r.text ?? r.stdout + r.stderr);
  assert.equal(r.value?.error?.code, "COSIGN_TIMEOUT", r.text ?? r.stdout + r.stderr);
  assert.equal(r.value.error.context?.refusal, "CONTROL_AUTHORIZATION_INVALID", r.text ?? r.stdout);
  assert.equal(r.value.error.context?.timeoutReason, timeoutReason, r.text ?? r.stdout);
  assert.match(r.value.error.nextStep, timeoutReason === "REQUEST_EXPIRED" ? /^Ask the owner who prepared the request/ : /^Prepare the operation again with a new deadline/);
  assert.match(r.value.error.message, /deadline \(--cosign-timeout\) passed|can no longer be approved/, r.text ?? r.stdout);
};

async function anchorFixture(t) {
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: majority });
  const target = fakeRekorV2({ origin: "deadline.irontrellis.test" });
  const url = await serve(t, target);
  const logKey = join(h.dir, "target.pem");
  writeFileSync(logKey, pemOf(target));
  const args = ["anchor", "--kind", "rekor", "--url", url, "--log-key", logKey, "--log-origin", target.log.origin, "--allow-remote",
    "--reason", reason, "--history", h.history, "--cosign-dir", h.cosignDir];
  return { h, target, args };
}
async function witnessFixture(t) {
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: majority });
  const witness = await startFakeWitness({ name: "deadline", seed: 767 });
  t.after(() => witness.close());
  const args = ["witness", "add", witness.url, "--verifier-key", witness.verifierKey, "--allow-insecure-http", "--mode", "sync",
    "--reason", reason, "--history", h.history, "--cosign-dir", h.cosignDir];
  return { h, witness, args };
}
const trustedCopy = (h) => {
  const trusted = join(h.dir, "independent.jsonl");
  writeFileSync(trusted, readFileSync(h.history), { mode: 0o600 });
  return trusted;
};

test("deadlineFirst: a core authorization refusal after the deadline is COSIGN_TIMEOUT (refusal and detail kept); anything else is reported as it is", async () => {
  const past = { deadline: realNow() - 1, monotonicDeadline: performance.now() - 1 };
  const future = { deadline: realNow() + LATER, monotonicDeadline: performance.now() + LATER };
  const refusal = () => { throw new core.EngineError("CONTROL_AUTHORIZATION_INVALID", "Witness disclosure approval expired.", { witnessRegistration: { status: "registered" } }); };
  await assert.rejects(deadlineFirst(past, refusal), (e) => e.code === "COSIGN_TIMEOUT" && e.context.refusal === "CONTROL_AUTHORIZATION_INVALID" && // f22 step 6 (MR-193): the code, not Core's sentence
    
    e.context.witnessRegistration.status === "registered");
  await assert.rejects(deadlineFirst({ deadline: realNow() + LATER, monotonicDeadline: performance.now() - 1 }, refusal), (e) => e.code === "COSIGN_TIMEOUT", "the monotonic deadline counts too");
  await assert.rejects(deadlineFirst(future, refusal), (e) => e instanceof core.EngineError && e.code === "CONTROL_AUTHORIZATION_INVALID", "before the deadline: as it is");
  await assert.rejects(deadlineFirst(undefined, refusal), (e) => e instanceof core.EngineError && e.code === "CONTROL_AUTHORIZATION_INVALID", "no ceremony: as it is");
  await assert.rejects(deadlineFirst(past, () => { throw new core.EngineError("HISTORY_CONFLICT", "moved"); }), (e) => e.code === "HISTORY_CONFLICT", "another code: as it is");
  await assert.rejects(deadlineFirst(past, () => { throw Object.assign(new Error("Anchor disclosure authority changed before commit."), { code: "CONTROL_AUTHORIZATION_INVALID" }); }),
    (e) => e.code === "CONTROL_AUTHORIZATION_INVALID" && !(e instanceof core.EngineError), "not a core refusal: as it is");
  assert.equal(await deadlineFirst(past, () => 7), 7, "a result passes through");
});

test("anchor --allow-remote: the deadline passes before the disclosure is prepared: COSIGN_TIMEOUT, nothing stored or sent", async (t) => {
  const { h, target, args } = await anchorFixture(t);
  const before = readFileSync(h.history);
  const done = await start([...args, "--cosign-timeout", "1ms"]).done;
  expectDeadline(done, /deadline/);
  assert.deepEqual(preparedFiles(h.cosignDir), []);
  assert.deepEqual(posts(target), []);
  assert.deepEqual(readFileSync(h.history), before);
});

test("anchor --allow-remote: the deadline passes as the ceremony starts (the core's check runs first): COSIGN_TIMEOUT, nothing stored or sent", async (t) => {
  const { h, target, args } = await anchorFixture(t);
  const before = readFileSync(h.history);
  const move = movableClock(t);
  OVERRIDE_PLAN.beforeDisclosure = async () => { delete OVERRIDE_PLAN.beforeDisclosure; move(LATER); };
  t.after(() => { delete OVERRIDE_PLAN.beforeDisclosure; });
  const r = await cli([...args, "--cosign-timeout", "5m"]);
  expectDeadline(r, /deadline/);
  assert.deepEqual(preparedFiles(h.cosignDir), [], "the requester's approval was not stored");
  assert.deepEqual(posts(target), []);
  assert.deepEqual(readFileSync(h.history), before);
});

test("witness add --allow-insecure-http: the deadline passes before the disclosure is prepared: COSIGN_TIMEOUT, nothing stored or sent", async (t) => {
  const { h, witness, args } = await witnessFixture(t);
  const before = readFileSync(h.history);
  const done = await start([...args, "--cosign-timeout", "1ms"]).done;
  expectDeadline(done, /elapsed|expired/);
  assert.deepEqual(preparedFiles(h.cosignDir), []);
  assert.equal(witness.state.registrations, 0);
  assert.deepEqual(readFileSync(h.history), before);
});

for (const kind of ["anchor", "witness"])
  test(`co-signer: a ${kind} disclosure request whose deadline has passed: COSIGN_TIMEOUT (the request expired), no approval written`, async (t) => {
    const { h, args } = kind === "anchor" ? await anchorFixture(t) : await witnessFixture(t);
    const trusted = trustedCopy(h);
    const writer = start([...args, "--cosign-timeout", "5m"]);
    const prepared = await nthPrepared(h.cosignDir, 1, writer);
    writer.child.kill();
    await writer.done;
    const move = movableClock(t);
    move(LATER);
    const r = await cli(["cosign", prepared, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
    expectDeadline(r, kind === "anchor" ? /deadline/ : /elapsed|expired/, "REQUEST_EXPIRED");
    assert.match(r.text, /can no longer be approved/);
    assert.deepEqual(entries(h.cosignDir), [], "no approval written");
  });
