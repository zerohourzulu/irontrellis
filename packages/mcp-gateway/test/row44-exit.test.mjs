// MR-417 (gate69 row 44, R3.iii): the gateway's stop (cli.ts) ends the process through exitAfterTreeKills. On Windows a command
// signer's tree kill may still be waiting on taskkill /T when the process is about to exit; process.exit would end taskkill with
// it (libuv's kill-on-close job), and a detached grandchild of the signer would survive. The exit waits for the kill (at most
// its 2,000 ms bound), so the grandchild is gone when the process has exited.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPair } from "@ramex-labs/irontrellis";

const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; } };
async function gone(pid, ms = 5000) { const end = Date.now() + ms; while (alive(pid) && Date.now() < end) await new Promise((r) => setTimeout(r, 50)); return !alive(pid); }

/**
 * One run of the row-44 child: a command signer whose detached grandchild outlives it, a stop made while the tree kill is pending,
 * and the gateway's exit (exitAfterTreeKills). `standInBody` is the taskkill stand-in's code after its start mark: the real
 * taskkill.exe (default), or a forced answer. Every process is killed by PID in the cleanup.
 */
async function row44Run(t, standInBody) {
  const dir = mkdtempSync(join(tmpdir(), "it-row44x-"));
  const report = join(dir, "signer.json"), started = join(dir, "taskkill.started"), status = join(dir, "taskkill.status"), pids = [];
  t.after(async () => {
    if (existsSync(report)) { const seen = JSON.parse(readFileSync(report, "utf8")); pids.push(seen.signer, seen.grandchild); }
    const all = [...new Set(pids.filter((pid) => Number.isSafeInteger(pid) && pid > 0))];
    for (const pid of all) if (alive(pid)) try { process.kill(pid, "SIGKILL"); } catch { /* gone */ }
    for (const pid of all) assert.equal(await gone(pid), true, `cleanup: process ${pid} is gone (no orphan is left)`);
    rmSync(dir, { recursive: true, force: true });
  });
  // The signer: reads its request, starts a detached grandchild (outside the kill-on-close job, as a real signer's helper is),
  // reports both pids, and never answers. Every helper ends itself after 60 s.
  const signerFile = join(dir, "signer.mjs");
  writeFileSync(signerFile, [
    'import { spawn } from "node:child_process";', 'import { writeFileSync } from "node:fs";',
    "for await (const chunk of process.stdin) void chunk;",
    'const grandchild = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000); setTimeout(() => process.exit(0), 60000).unref()"], { stdio: "ignore", detached: true }).pid;',
    "writeFileSync(process.argv[2], JSON.stringify({ signer: process.pid, grandchild }));",
    "setInterval(() => {}, 1000); setTimeout(() => process.exit(0), 60000).unref();", "",
  ].join("\n"));
  // MR-464: taskkill /T /F runs through a stand-in that records its start and waits 300 ms first, so the child can stop while the
  // tree kill is pending. The stand-in is the gateway's child (in its kill-on-close job), as taskkill is. It records its exit status.
  const standIn = join(dir, "taskkill-standin.mjs");
  writeFileSync(standIn, [
    'import { spawnSync } from "node:child_process";', 'import { writeFileSync } from "node:fs";', 'import { join } from "node:path";',
    "const [started, ...args] = process.argv.slice(2);", "writeFileSync(started, String(Date.now()));",
    "await new Promise((resolve) => setTimeout(resolve, 300));",
    standInBody ?? 'const r = spawnSync(join(process.env.SystemRoot, "System32", "taskkill.exe"), args, { encoding: "utf8", windowsHide: true }); process.stderr.write(r.stderr ?? ""); writeFileSync(started + ".status", String(r.status)); process.exit(r.status ?? 1);',
    "",
  ].join("\n"));
  const pair = generateKeyPair("ed25519", "owner:1");
  const child = spawn(process.execPath, ["--experimental-strip-types", join(import.meta.dirname, "support", "row44-exit-child.mjs"), signerFile, report, pair.credential, standIn, started], { stdio: ["ignore", "pipe", "pipe"] });
  pids.push(child.pid); // listed for the cleanup before any assertion
  let out = "", err = "";
  child.stdout.on("data", (chunk) => { out += chunk; });
  child.stderr.on("data", (chunk) => { err += chunk; });
  const LIMIT_MS = 2000 + 2000 + 8000;
  const exited = await Promise.race([new Promise((resolve) => child.on("exit", (code) => resolve({ code }))), new Promise((resolve) => setTimeout(() => resolve(undefined), LIMIT_MS))]);
  assert.ok(existsSync(report), `setup: the signer started and reported (out: ${out} err: ${err})`);
  const seen = JSON.parse(readFileSync(report, "utf8"));
  assert.ok(existsSync(started), `setup: the signer timed out and its tree kill started (out: ${out} err: ${err})`);
  assert.match(out, /^stop while pending$/m, `setup: the stop came while the tree kill was pending (out: ${out})`);
  assert.notEqual(exited, undefined, `the process exited (within ${LIMIT_MS} ms)`);
  assert.equal(exited.code, 0, "the exit code is the stop's, whatever the tree kill did: " + err);
  const refused = /^refused (.*)$/m.exec(out);
  assert.ok(refused, `the refusal was written (out: ${out} err: ${err})`);
  assert.ok(out.indexOf("refused ") < out.search(/^exit /m), `the refusal came before the exit (out: ${out})`);
  const taskkillStatus = existsSync(started + ".status") ? Number(readFileSync(started + ".status", "utf8")) : undefined;
  return { seen, out, err, refusal: JSON.parse(refused[1]), taskkillStatus };
}
// MR-476 D: the gateway's exit notice for a tree kill it could not confirm (the refusal's own words, never "stopped").
const NOTICE = /^irontrellis-mcp-gateway: when the gateway stopped, a command signer \(.+, pid \d+\) was being stopped: .+\.$/m;
/** Whether this process runs as an elevated administrator (whoami /groups lists the High Mandatory Level). */
function elevatedAdmin() {
  const r = spawnSync(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "whoami.exe"), ["/groups"], { encoding: "utf8", timeout: 30_000 });
  assert.equal(r.status, 0, "premise: whoami /groups ran: " + (r.stderr ?? ""));
  return /S-1-16-12288/.test(r.stdout);
}

test("MR-351 row 44 (MR-417, MR-476 D): the gateway's exit waits for a pending tree kill; where taskkill stops the tree the signer's grandchild does not survive and nothing is said; where it cannot (a standard user, founder 2A), the exit says so in the refusal's words", { skip: process.platform === "win32" ? false : "Windows only: elsewhere the tree is killed with its process group at once" }, async (t) => {
  const r = await row44Run(t);
  if (r.taskkillStatus === 0) {
    assert.equal(await gone(r.seen.grandchild, 500), true, "the signer's grandchild is gone once the process has exited (the exit waited for taskkill /T)");
    assert.equal(await gone(r.seen.signer, 500), true, "the signer is gone too");
    assert.doesNotMatch(r.err, NOTICE, "the tree was stopped: no notice");
    // MR-464: one outcome, race-free: the refusal, with its full code and detail (taskkill exited 0 and the signer's end was seen).
    assert.deepEqual({ code: r.refusal.code, detail: r.refusal.detail }, { code: "SIGNER_FAILED", detail: { signer: "command", reason: "TIMEOUT" } });
    assert.match(r.refusal.message, /did not answer in time \(its timeoutMs\) and was stopped; nothing was signed$/);
    return;
  }
  // The founder's 2A limitation: taskkill could not stop the tree (a standard user in a non-interactive session): it was refused
  // (a non-zero status), or it ran past its 2,000 ms bound and was stopped there (no status; MR-453 measured about 5 s when it is
  // denied).
  assert.equal(elevatedAdmin(), false, "premise: only a non-elevated account is refused by taskkill here (status " + r.taskkillStatus + ")");
  const timedOut = r.taskkillStatus === undefined;
  assert.equal(r.refusal.detail.stop, timedOut ? "tree-kill-timeout" : "tree-kill-failed", "premise: the tree kill was not confirmed: " + JSON.stringify(r.refusal.detail));
  assert.match(r.err, NOTICE, "the exit says the tree kill was not confirmed: " + r.err);
  assert.match(r.err, timedOut ? /taskkill did not finish within 2000 ms, so the processes it started may still run/ : /taskkill could not stop the processes it started/, r.err);
  assert.doesNotMatch(r.err.match(NOTICE)[0], /: the signer was stopped\.$/, "never a bare \"stopped\"");
});

test("MR-476 D (forced, any Windows account): a tree kill that taskkill refuses (Access is denied) is said at the gateway's exit, in the refusal's words, with the next step; the exit code is unchanged", { skip: process.platform === "win32" ? false : "Windows only: the exit waits for tree kills only there" }, async (t) => {
  const denied = 'process.stderr.write("ERROR: The process with PID " + args[args.length - 1] + " (child process of PID 1) could not be terminated.\\r\\nReason: Access is denied.\\r\\n"); writeFileSync(started + ".status", "1"); process.exit(1);';
  const r = await row44Run(t, denied);
  assert.equal(r.taskkillStatus, 1, "premise: the forced stand-in answered as taskkill does when it is refused");
  assert.match(r.err, NOTICE, "the exit notice: " + r.err);
  assert.match(r.err, /taskkill could not stop the processes it started \(Access is denied\.?\)/, r.err);
  assert.match(r.err, /Next step: end any processes left from /, r.err);
  assert.equal(r.refusal.detail.stop, "tree-kill-failed", JSON.stringify(r.refusal.detail));
});
