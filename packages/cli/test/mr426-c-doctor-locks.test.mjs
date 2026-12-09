// MR-426 group C, M3 (Fable review of ea859003; the Coordinator's ruling): doctor reads the disposition log, so it also shows the
// log's lock files: a lock a writer kept after its work (or holds now), one left by a writer that has ended, a holder on another
// host, and one it cannot read. Unit checks of dispositionLockFindings, then the same through the built CLI (doctor --json).
// Build first (pnpm build).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { runBounded } from "./support/bounded-child.mjs";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/doctor.js")), "build the package first: pnpm build");
// Read from the module object, so a build without it fails at the assertion that needs it (not at import).
const doctorModule = await import("../dist/doctor.js");
const core = await import("@ramex-labs/irontrellis");
const DEAD_PID = Number(spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8" }).stdout);
const holder = (pid, host = hostname()) => JSON.stringify({ pid, hostname: host, createdAt: 0, token: "a".repeat(32) });
const scratch = (t) => { const d = mkdtempSync(join(tmpdir(), "it-mr426c-doc-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
const findings = (log) => {
  assert.equal(typeof doctorModule.dispositionLockFindings, "function", "doctor exports dispositionLockFindings (before: doctor did not look at the log's lock files)");
  return doctorModule.dispositionLockFindings(log);
};

test("MR-426 M3 (doctor): no lock files beside the log: no lock finding", (t) => {
  const log = join(scratch(t), "h.jsonl.dispositions.jsonl");
  assert.deepEqual(findings(log), [], "nothing to report when no writer holds or left a lock file");
});

test("MR-426 M3 (doctor): a lock held by a running process is shown with its holder; one left by an ended writer says the next writer takes it over", (t) => {
  const log = join(scratch(t), "h.jsonl.dispositions.jsonl"), lock = log + ".lock", guard = lock + ".reclaim";
  writeFileSync(lock, holder(process.pid));
  let f = findings(log);
  assert.equal(f.length, 1);
  assert.equal(f[0].code, "DISPOSITION_LOCK_HELD");
  assert.equal(f[0].level, "WARN");
  assert.match(f[0].message, new RegExp("held by pid " + process.pid + " on this host .*a process that is running"));
  assert.match(f[0].message, /could not remove it after its work \(it stays until that process ends\)/, "names the kept-lock case to the operator");
  writeFileSync(lock, holder(DEAD_PID));
  writeFileSync(guard, holder(DEAD_PID));
  f = findings(log);
  assert.deepEqual(f.map((x) => x.code), ["DISPOSITION_LOCK_LEFT", "DISPOSITION_LOCK_LEFT"]);
  assert.match(f[0].message, /was left by pid \d+, which has ended.*the next writer of the log takes it over/);
  assert.match(f[1].message, /take-over guard .* a writer that must take over a lock left by an ended writer removes it first/);
  writeFileSync(guard + ".reclaim", holder(DEAD_PID));
  f = findings(log);
  assert.equal(f[2]?.code, "DISPOSITION_LOCK_LEFT");
  assert.match(f[2].fix, /then remove .*\.lock\.reclaim and .*\.lock\.reclaim\.reclaim/, "the guard's own guard left by an ended writer is removed by hand");
});

test("MR-426 M3 (doctor): a holder on another host, and a lock file it cannot read, are shown as never taken over", (t) => {
  const log = join(scratch(t), "h.jsonl.dispositions.jsonl"), lock = log + ".lock";
  writeFileSync(lock, holder(4242, "another-host.example"));
  let f = findings(log);
  assert.equal(f[0]?.code, "DISPOSITION_LOCK_HELD");
  assert.match(f[0].message, /held by pid 4242 on host another-host\.example.*never taken over from this host/);
  writeFileSync(lock, "not a lock");
  f = findings(log);
  assert.equal(f[0]?.code, "DISPOSITION_LOCK_UNREADABLE");
  assert.match(f[0].message, /names no holder this command can read/);
});

test("MR-426 M3 (doctor --json): the lock a running writer holds beside a history's disposition log is a finding", async (t) => {
  const dir = scratch(t), history = join(dir, "h.jsonl");
  // MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command).
  const run = (args) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" } })
    .then(({ code, stdout, stderr }) => ({ code, stdout, stderr }));
  const init = await run(["init", "--history", history]);
  assert.equal(init.code, 0, "guard: init: " + init.stdout + init.stderr);
  const text = "TEST NOTICE: doctor and the lock.";
  const log = history + ".dispositions.jsonl";
  core.appendIntent(log, { path: "verify --accept-missing-anchor-entries", readOnly: true, noticeId: "n/1", noticeText: text, noticeSha256: "0x" + createHash("sha256").update(text, "utf8").digest("hex"), reason: "doctor lock test", args: [] });
  writeFileSync(log + ".lock", holder(process.pid));
  const r = await run(["doctor", history, "--json"]);
  let value; try { value = JSON.parse(r.stdout); } catch { value = undefined; }
  assert.ok(value !== undefined, "doctor printed JSON: " + r.stdout + r.stderr);
  const held = value.findings.find((f) => f.code === "DISPOSITION_LOCK_HELD");
  assert.ok(held !== undefined, "doctor shows the held lock (before: no finding named it): " + value.findings.map((f) => f.code).join(", "));
  assert.match(held.message, new RegExp("held by pid " + process.pid + " "));
});
