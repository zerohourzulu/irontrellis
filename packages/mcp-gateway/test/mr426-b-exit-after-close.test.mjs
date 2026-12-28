// MR-426 group B (Fable review of ea859003, L6): the gateway's stop closes the gateway, then exits through exitAfterTreeKills. When
// close() rejects while a tree kill is pending (Windows), the rejection is caught: the process still waits for the pending kill and
// exits with the code it would have used (0). Uncaught, the rejected promise ended the process first, with code 1 and a stack,
// cutting taskkill short. Runs on every host: the child forces process.platform to "win32" and stands in for taskkill.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPair } from "@ramex-labs/irontrellis";

const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; } };
async function gone(pid, ms = 5000) { const end = Date.now() + ms; while (alive(pid) && Date.now() < end) await new Promise((r) => setTimeout(r, 50)); return !alive(pid); }

test("MR-426 L6: a failed gateway close still waits for the pending tree kill and exits 0", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "it-mr426b-x-"));
  const report = join(dir, "signer.json"), done = join(dir, "standin.done"), started = join(dir, "standin.started"), pids = [];
  t.after(async () => {
    if (existsSync(report)) pids.push(JSON.parse(readFileSync(report, "utf8")).signer);
    if (existsSync(done)) pids.push(JSON.parse(readFileSync(done, "utf8")).pid);
    const all = [...new Set(pids.filter((pid) => Number.isSafeInteger(pid) && pid > 0))];
    for (const pid of all) if (alive(pid)) try { process.kill(pid, "SIGKILL"); } catch { /* gone */ }
    for (const pid of all) assert.equal(await gone(pid), true, `cleanup: process ${pid} is gone (no orphan is left)`);
    rmSync(dir, { recursive: true, force: true });
  });
  // The signer reports its pid and never answers; the taskkill stand-in records its start, kills nothing and ends after 800 ms,
  // recording when. MR-464: the stop comes while that tree kill is pending (once the stand-in started), not after the refusal:
  // since MR-455 the refusal itself waits for the tree kill, so a stop after it finds nothing pending and tests no wait.
  const signerFile = join(dir, "signer.mjs"), standIn = join(dir, "taskkill.mjs");
  writeFileSync(signerFile, `import { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(report)}, JSON.stringify({ signer: process.pid }));\nsetInterval(() => {}, 1000); setTimeout(() => process.exit(0), 30000).unref();\n`);
  writeFileSync(standIn, 'import { writeFileSync } from "node:fs";\nwriteFileSync(process.argv[3], String(Date.now()));\nsetTimeout(() => { writeFileSync(process.argv[2], JSON.stringify({ pid: process.pid, at: Date.now() })); process.exit(0); }, 800);\n');
  const pair = generateKeyPair("ed25519", "owner:1");
  const child = spawn(process.execPath, ["--experimental-strip-types", join(import.meta.dirname, "support", "mr426-b-exit-after-close-child.mjs"), signerFile, standIn, done, pair.credential, started], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
  pids.push(child.pid); // listed for the cleanup before any assertion
  let out = "", err = "";
  child.stdout.on("data", (chunk) => { out += chunk; });
  child.stderr.on("data", (chunk) => { err += chunk; });
  const LIMIT_MS = 300 + 2000 + 8000;
  const exited = await Promise.race([new Promise((resolve) => child.on("exit", (code, signal) => resolve({ code, signal }))), new Promise((resolve) => setTimeout(() => resolve(undefined), LIMIT_MS))]);
  assert.ok(existsSync(started), `setup: the signer timed out and its tree kill started (taskkill stand-in) (out: ${out} err: ${err})`);
  assert.match(out, /^stop while pending$/m, `setup: the stop came while the tree kill was pending (out: ${out})`);
  assert.notEqual(exited, undefined, `the process exited (within ${LIMIT_MS} ms)`);
  assert.deepEqual(exited, { code: 0, signal: null }, `a failed close keeps the stop's exit code 0 (not 1 from an unhandled rejection): ${err}`);
  assert.doesNotMatch(err, /close failed/, "the close's rejection is handled, not printed as an unhandled one");
  const exitLine = /^exit (\d+) (\d+)$/m.exec(out);
  assert.ok(exitLine, `the exit was recorded (out: ${out})`);
  assert.ok(existsSync(done), "the pending tree kill's taskkill ran to its end before the exit (not cut short)");
  const standInEnd = JSON.parse(readFileSync(done, "utf8")).at;
  assert.ok(Number(exitLine[2]) >= standInEnd, `the exit came after taskkill ended (exit ${exitLine[2]}, taskkill ended ${standInEnd})`);
  // MR-464 (replaces the setup line "refused SIGNER_FAILED TIMEOUT"): one outcome, race-free (the child defers its exit by one
  // macrotask): the refusal, with its full code and detail (taskkill exited 0 and the signer's end was seen: "was stopped"),
  // written before the exit.
  const refused = /^refused (.*)$/m.exec(out);
  assert.ok(refused, `the refusal was written (out: ${out} err: ${err})`);
  const refusal = JSON.parse(refused[1]);
  assert.deepEqual({ code: refusal.code, detail: refusal.detail }, { code: "SIGNER_FAILED", detail: { signer: "command", reason: "TIMEOUT" } });
  assert.match(refusal.message, /did not answer in time \(its timeoutMs\) and was stopped; nothing was signed$/);
  assert.ok(out.indexOf("refused ") < out.search(/^exit /m), `the refusal came before the exit (out: ${out})`);
});
