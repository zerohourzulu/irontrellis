// SPEC-HEAP-SELF-RAISE-05 T9 and T10 (duty dispose): command code in the restarted image never sees the marker, even through a
// signer command told to pass it on; and a /dev/stdin --checklist survives the restart.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { chmodSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { BIN, childEnv, heap, lines, raiseSeams, restartedOnce, run, workDir } from "./support/heap-b-harness.mjs";
import { assertRefusedCannotRestart, RESTART } from "./support/heap-restart.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const GATEWAY = fileURLToPath(new URL("../../mcp-gateway/dist/cli.js", import.meta.url));
const core = await import("@ramex-labs/irontrellis");
const need = (file, command) => heap.ownerWriteHeapNeedMiB(statSync(file).size, command);

test("T9: a signer command started by a raised write does not get the marker, even when --pass-env names it; a passed variable does reach it", () => {
  const dir = workDir("t9"), history = join(dir, "h.jsonl"), log = join(dir, "signer-env.jsonl");
  const pair = core.generateKeyPair("ed25519", "owner:1");
  const signer = join(dir, "signer.mjs");
  writeFileSync(signer, [
    'import { createPrivateKey, sign } from "node:crypto";',
    'import { appendFileSync } from "node:fs";',
    "const chunks = []; for await (const chunk of process.stdin) chunks.push(chunk);",
    'const request = JSON.parse(Buffer.concat(chunks).toString("utf8"));',
    "appendFileSync(" + JSON.stringify(log) + ', JSON.stringify({ purpose: request.purpose, names: Object.keys(process.env).sort(), marker: process.env.IRONTRELLIS_HEAP_RAISE ?? null, passed: process.env.HEAPB_PASSED ?? null }) + "\\n");',
    'const seed = Buffer.from(' + JSON.stringify(pair.privateKey.replace(/^0x/, "")) + ', "hex");',
    'const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });',
    'process.stdout.write(JSON.stringify({ signature: sign(null, Buffer.from(request.message, "base64"), key).toString("base64") }) + "\\n");',
  ].join("\n"), { mode: 0o700 });
  chmodSync(signer, 0o700);
  const init = run(BIN, [], ["init", "--history", history, "--signer", "command", "--public-key", pair.credential, "--signer-command", JSON.stringify([process.execPath, signer]),
    "--pass-env", "IRONTRELLIS_HEAP_RAISE,HEAPB_PASSED", "--no-next-key", "--reason", "T9: a command-signer history", "--json"], childEnv(dir, { HEAPB_PASSED: "yes" }));
  assert.equal(init.status, 0, init.stdout + init.stderr);
  writeFileSync(log, "");
  const trace = join(dir, "trace.jsonl");
  const r = run(BIN, [], ["agent", "create", "bot-t9", "--history", history, "--json"], childEnv(dir, { ...raiseSeams(dir, need(history, "agent create")), HEAPB_PASSED: "yes" }));
  let calls;
  if (!RESTART.can) {
    // MR-464 Windows arm: no restart, so no image ever holds the marker; the raised write ends in A's refusal before any
    // signing. The same write without the raise seams starts the signer: the marker is absent and the passed variable arrives.
    assertRefusedCannotRestart("T9 raised", { trace: lines(trace), r, command: "agent create" });
    assert.deepEqual(lines(log), [], "the refused write started no signer");
    const plain = run(BIN, [], ["agent", "create", "bot-t9", "--history", history, "--json"], childEnv(dir, { HEAPB_PASSED: "yes" }));
    assert.equal(plain.status, 0, plain.stdout + plain.stderr);
    calls = lines(log);
  } else {
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.ok(restartedOnce(lines(trace)), "the write was raised: " + JSON.stringify(lines(trace)));
    calls = lines(log);
  }
  assert.ok(calls.length >= 1, "the signer was started by the write");
  for (const c of calls) {
    assert.equal(c.marker, null, "the marker never reaches the signer");
    assert.ok(!c.names.includes("IRONTRELLIS_HEAP_RAISE"));
    assert.equal(c.passed, "yes", "a passed variable does reach it (the contrast)");
  }
});

test("T10: duty dispose --checklist /dev/stdin restarts once and records the piped checklist", () => {
  const dir = workDir("t10d"), caseDir = join(dir, "case");
  const plain = childEnv(dir);
  const made = spawnSyncBounded(process.execPath, [GATEWAY, "setup", caseDir, "--investigation"], { encoding: "utf8", env: plain }, 120_000);
  assert.equal(made.status, 0, made.stdout + made.stderr);
  const history = join(caseDir, "history.jsonl"), env = { ...plain, IRONTRELLIS_HISTORY: history };
  const it = (args, extra = {}, input = "") => { const x = spawnSyncBounded(process.execPath, [BIN, ...args, "--json"], { encoding: "utf8", env: { ...env, ...extra }, input }, 120_000); let json; try { json = JSON.parse(x.stdout); } catch { json = undefined; } return { ...x, json }; };
  const session = ["--session", "worker:1", "--session-key", join(caseDir, "worker.key")];
  const selection = ["--incident", join(caseDir, "incident.txt"), "--attester-role", "analyst"];
  const described = it(["duty", "describe", "duty:incident-42", ...selection, ...session]);
  assert.equal(described.status, 0, described.stdout + described.stderr);
  assert.equal(it(["grant", "duty:activate", "--to", "worker", "--actions", "ACTIVATE_DUTY_POLICY", "--resources", described.json.activationResource, "--expires", "+1h"]).status, 0);
  assert.equal(it(["duty", "activate", "investigation", "--duty", "duty:incident-42", ...selection, "--authority", "duty:activate", ...session]).status, 0);
  for (const [grant, action] of [["duty:attest", "ATTEST_DUTY_FINDING"], ["duty:dispose", "RECORD_DUTY_DISPOSITION"]])
    assert.equal(it(["grant", grant, "--to", "worker", "--actions", action, "--resources", described.json.findingResource, "--expires", "+1d"]).status, 0);
  const checklist = JSON.stringify(Object.fromEntries(["SOURCE_REVIEWED", "HISTORY_REVIEWED", "FINDING_RECORDED", "CONTROL_REVIEWED"].map((k) => [k, { state: "SATISFIED", reason: "T10 piped checklist " + k }])));
  const trace = join(dir, "trace.jsonl");
  const disposed = it(["duty", "dispose", "first", "--duty", "duty:incident-42", "--disposition", "COMPLETED_UNDER_POLICY", "--report-digest", "0x" + "d".repeat(64), "--checklist", "/dev/stdin",
    "--attestation-authority", "duty:attest", "--disposition-authority", "duty:dispose", ...session], raiseSeams(dir, need(history, "duty dispose")), checklist);
  if (!RESTART.can) {
    // MR-464 Windows arm: /dev/stdin names descriptor 0 on every platform (core platform.ts readInputFileSync). The raised run
    // refuses as A says, nothing recorded; the same disposal without the raise seams reads the piped checklist and records it.
    assertRefusedCannotRestart("T10 raised", { trace: lines(trace), r: disposed, command: "duty dispose" });
    assert.ok(!readFileSync(history, "utf8").includes("T10 piped checklist CONTROL_REVIEWED"), "nothing recorded");
    const plainRun = it(["duty", "dispose", "first", "--duty", "duty:incident-42", "--disposition", "COMPLETED_UNDER_POLICY", "--report-digest", "0x" + "d".repeat(64), "--checklist", "/dev/stdin",
      "--attestation-authority", "duty:attest", "--disposition-authority", "duty:dispose", ...session], {}, checklist);
    assert.equal(plainRun.status, 0, "/dev/stdin is read on Windows too: " + plainRun.stdout + plainRun.stderr);
    assert.deepEqual([plainRun.json.alreadyRecorded, plainRun.json.view.dutyDisposition], [false, "COMPLETED_UNDER_POLICY"]);
    assert.ok(readFileSync(history, "utf8").includes("T10 piped checklist CONTROL_REVIEWED"), "the checklist read from stdin is recorded");
    return;
  }
  assert.equal(disposed.status, 0, disposed.stdout + disposed.stderr);
  assert.ok(restartedOnce(lines(trace)), JSON.stringify(lines(trace)));
  assert.deepEqual([disposed.json.alreadyRecorded, disposed.json.view.dutyDisposition], [false, "COMPLETED_UNDER_POLICY"]);
  assert.ok(readFileSync(history, "utf8").includes("T10 piped checklist CONTROL_REVIEWED"), "the checklist read from stdin is recorded");
});
