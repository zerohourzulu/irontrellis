import test from "node:test";
import assert from "node:assert/strict";
import { lstatSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { tracked } from "./support/tmp.mjs";
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts"); // A-185.3 / A-194: older formats are test tooling

const { createLocalDomain, createLocalOwner } = await import("../src/owner.ts");
const { openLocalEvidenceTool, selectEvidence } = await import("../src/evidence.ts");
const { openLocalExecution, commitTerms } = await import("../src/execution.ts");
const { createPacketExecutor, selectInput } = await import("../src/adapters/packet-executor.ts");
const { noteWindowsIdVerdict } = await import("../src/platform.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const { LEGACY_FORMAT, TRELLIS_FORMAT, TRELLIS2_FORMAT } = await import("../src/events.ts");

const code = (value) => (e) => e.code === value;
async function setup(t, format) {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-evidence-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const inputDirectory = join(dir, "source"), outputDirectory = join(dir, "packets");
  mkdirSync(inputDirectory, { mode: 0o700 });
  mkdirSync(outputDirectory, { mode: 0o700 });
  writeFileSync(join(inputDirectory, "incident.txt"), "Synthetic event: review this.\n", { mode: 0o600 });
  const pair = generateKeyPair(format === LEGACY_FORMAT ? "eip191-personal-sign-keccak256" : "ed25519", "key");
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain({ format }), owner: "operations", controller: "operator", now: () => 100, format, [FORMAT1_TEST_TOOLING]: true };
  const owner = await createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift", number: 1 });
  await owner.admitRuntime({ session: "session", agent: "bea", epoch: 1, key: "key", credential: pair.credential, expiresAt: 200 });
  await owner.grant({ id: "collect", to: "bea", actions: ["collect-evidence-packet"], resources: ["incident:42"], expiresAt: 200 });
  const options = { ...config, session: "session", signHash: signHashWith(pair), inputDirectory, outputDirectory, selection: selectEvidence(inputDirectory), resource: "incident:42", role: "reviewer", tenure: "shift" };
  const tool = openLocalEvidenceTool(options), request = { operationId: "collect:42", resource: "incident:42" };
  return { tool, owner, options, request, config };
}

for (const format of [LEGACY_FORMAT, TRELLIS_FORMAT, TRELLIS2_FORMAT]) {
  const label = format === LEGACY_FORMAT ? "legacy" : format === TRELLIS_FORMAT ? "format 1" : "format 2";

  test(`${label}: protected file collection has durable typed acknowledgment and restart reconciliation`, async (t) => {
    const { tool, request, options, config } = await setup(t, format);
    const answer = await tool.collect(request);
    assert.equal(answer.result.status, "EXECUTION_RESULT");
    assert.equal(answer.result.invocation.status, "SUBMITTED");
    assert.equal(answer.packet.status, "PACKET_VERIFIED");
    const folder = join(options.outputDirectory, createHash("sha256").update(request.operationId).digest("hex"));
    assert.deepEqual(readFileSync(join(folder, "packet/files/incident.txt")), readFileSync(join(options.inputDirectory, "incident.txt")));
    const before = readFileSync(config.historyFile), again = await openLocalEvidenceTool(options).collect(request);
    assert.equal(again.result.status, "RECONCILIATION_ONLY");
    assert.equal(again.packet.status, "PACKET_VERIFIED");
    assert.deepEqual(readFileSync(config.historyFile), before);
    assert.equal((await tool.recordReceipt(request)).recording.status, "ADMITTED");
    assert.equal(tool.inspect(request).status, "PACKET_VERIFIED");
    assert.equal(tool.inspect({ ...request, operationId: "never" }).status, "NOT_STARTED");
  });

  test(`${label}: denial, caller paths and resource substitution cannot copy or create attempt directories`, async (t) => {
    const { tool, owner, request, options } = await setup(t, format);
    await owner.revoke("collect");
    assert.equal((await tool.collect(request)).result.status, "NOT_AUTHORIZED");
    await assert.rejects(tool.collect({ ...request, resource: "incident:other" }), code("INVALID_INPUT"));
    await assert.rejects(tool.collect({ ...request, inputDirectory: "/etc" }), code("INVALID_INPUT"));
    assert.deepEqual(readdirSync(options.outputDirectory), []);
  });

  test(`${label}: old still-live tool is fenced and input changes do not silently change the selected work`, async (t) => {
    const { tool, owner, request, options } = await setup(t, format);
    writeFileSync(join(options.inputDirectory, "incident.txt"), "Changed");
    const changed = await tool.collect(request);
    assert.equal(changed.result.invocation.status, "OUTCOME_UNKNOWN");
    assert.notEqual(changed.packet.status, "PACKET_VERIFIED");
    await owner.advanceEpoch({ agent: "bea", from: 1, to: 2 });
    await assert.rejects(tool.collect({ ...request, operationId: "next" }), code("RUNTIME_NOT_CURRENT"));
    assert.equal((await tool.collect(request)).result.status, "RECONCILIATION_ONLY");
  });

  test(`${label}: retirement cannot interleave the synchronous protected effect; a late original ack remains recoverable`, async (t) => {
    const { options, owner } = await setup(t, format), operationId = "late:42", out = join(options.outputDirectory, "late");
    mkdirSync(out, { mode: 0o700 });
    const termsCommitment = commitTerms({ work: "late acknowledgement test" });
    const packet = createPacketExecutor({ ...options, outputDirectory: out, termsCommitment, intentId: operationId });
    let retirementDuringEffect = false, lateRetirement;
    const adapter = {
      adapterProfile: packet.adapterProfile,
      submit(submission) {
        // The owner's write is synchronous up to the store lock (local key material signs synchronously), so it collides with the held writer lock.
        const attempt = owner.advanceEpoch({ agent: "bea", from: 1, to: 2 }).then(() => assert.fail("must not append during the protected effect"), (error) => {
          assert.equal(error.code, "HISTORY_CONFLICT");
          retirementDuringEffect = true;
        });
        return packet.submit(submission).then(async (result) => { await attempt; lateRetirement = owner.advanceEpoch({ agent: "bea", from: 1, to: 2 }); await lateRetirement; return result; });
      },
      reconcile: (submission) => packet.reconcile(submission),
    };
    const runtime = openLocalExecution(options, adapter, "LOCAL_PACKET");
    const operation = { id: operationId, intentId: operationId, action: "collect-evidence-packet", resource: options.resource, role: options.role, tenure: options.tenure, termsCommitment };
    const result = await runtime.run(operation);
    assert.equal(retirementDuringEffect, true);
    assert.equal(result.invocation.status, "OUTCOME_UNKNOWN");
    assert.equal(packet.inspect().status, "PACKET_VERIFIED");
    const ack = readFileSync(join(out, "ack.json"));
    assert.equal((await runtime.run(operation)).status, "RECONCILIATION_ONLY");
    assert.deepEqual(readFileSync(join(out, "ack.json")), ack);
    assert.equal(owner.exportHistory().filter((e) => e.type === "TRANSACTION_INTENT_CONSUMED").length, 0);
    assert.equal(owner.exportHistory().filter((e) => e.type === "CONTROL_EPOCH_ADVANCED").length, 1);
  });
}

// MR-351 row 42 (adapters/packet-executor.ts): the two Windows branches of the local packet executor. The win32 arm runs
// with process.platform reporting "win32" (natively on a Windows host). Opens are observed by replacing node:fs openSync for
// the call (ESM named imports follow: syncBuiltinESMExports).
async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const fsMutable = createRequire(import.meta.url)("node:fs");
/** Runs `fn` and returns its value with every folder under `root` that was opened meanwhile (by any open flags). */
async function folderOpens(root, fn) {
  const real = fsMutable.openSync, seen = [];
  fsMutable.openSync = function (p, ...rest) {
    try { if (String(p).startsWith(root) && lstatSync(p).isDirectory()) seen.push(String(p)); } catch { /* not there yet */ }
    return real.call(this, p, ...rest);
  };
  syncBuiltinESMExports();
  try { return { value: await fn(), seen }; } finally { fsMutable.openSync = real; syncBuiltinESMExports(); }
}

test("MR-351 row 42: on Windows the packet executor never opens a folder to flush it, and an input whose id is not exact is refused", async (t) => {
  const win = await setup(t, TRELLIS2_FORMAT);
  // (a) Windows cannot open a folder to fsync it (NTFS journals folder changes): the packet is written and verified with
  // no folder of the output tree opened.
  const collected = await folderOpens(win.options.outputDirectory, () => asPlatform("win32", () => win.tool.collect(win.request)));
  assert.equal(collected.value.result.invocation.status, "SUBMITTED");
  assert.equal(collected.value.packet.status, "PACKET_VERIFIED");
  assert.deepEqual(collected.seen, [], "win32: no folder of the output tree was opened");
  if (process.platform !== "win32") {
    // Contrast (POSIX hosts): the same collection flushes the attempt, packet and files folders after their entries.
    const posix = await setup(t, TRELLIS2_FORMAT);
    const flushed = await folderOpens(posix.options.outputDirectory, () => posix.tool.collect(posix.request));
    assert.equal(flushed.value.packet.status, "PACKET_VERIFIED");
    assert.ok(flushed.seen.length >= 3, `POSIX: the folders are opened and flushed: ${JSON.stringify(flushed.seen)}`);
  }
  // (b) An input is read only when its name and the open file are exactly the same file: an id the Windows helper
  // reported as not exact (MR-308 M5) refuses the selection, where an exact one is selected.
  const input = win.options.inputDirectory, file = join(input, "incident.txt");
  const exact = await asPlatform("win32", () => selectInput(input));
  assert.deepEqual(exact.map((item) => [item.name, item.bytes]), [["incident.txt", readFileSync(file).length]]);
  const s = statSync(file, { bigint: true });
  noteWindowsIdVerdict(String(s.dev), String(s.ino), { vol64: "", tagged: false, check: 3 });
  const refused = await asPlatform("win32", () => { try { return selectInput(input); } catch (error) { return error; } });
  assert.equal(Array.isArray(refused), false, "an id that is not exact: no selection is returned");
  assert.match(String(refused?.message), /File identity changed/);
});
