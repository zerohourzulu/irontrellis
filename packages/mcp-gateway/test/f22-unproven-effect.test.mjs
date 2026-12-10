// M3 (FABLE-REVIEW-01, MR-212; the MR-183 rule): a raw file error, or an error with no closed code, on an ops command that
// writes proves nothing about the step it stopped, so its effect is "possible" unless a no-write test lists it; a write-class
// errno (ENOSPC, EIO, EROFS, EDQUOT, EFBIG) is "possible" on every command. recover-dead-host removes the lease file and then
// fails EIO on the folder sync: it must not say "Nothing was changed.". A read-only command (inspect, verify) keeps "nothing"
// for an errno that is not a write-class one. Build first: pnpm -r build.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { completeRefusal } from "../dist/refusal-complete.js";
import { acquireHostLease } from "../dist/operations.js";
import { tracked } from "./support/tmp.mjs";

const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
// MR-301: --import takes a URL; a Windows path ("C:\\…") is read as the URL scheme "c:" and refused, so pass the file URL.
const PRELOAD = new URL("./support/eio-after-lease-unlink-preload.mjs", import.meta.url).href;
const errno = (code, path) => Object.assign(new Error(code + ": canary system text, open '" + path + "'"), { code, errno: -1, syscall: "open", path });
const POSSIBLE = /Some files may have been written; check /;

test("M3: recover-dead-host removes the dead lease, then the folder sync fails EIO: FILE_UNAVAILABLE {EIO} with the possible sentence, never 'Nothing was changed.'", (t) => {
  const root = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-m3-deadhost-")))); // the gateway refuses a storage path through a link by design (macOS: /var)
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const storage = join(root, "records");
  mkdirSync(storage, { mode: 0o700 });
  // A dead process of this host holds the lease: a child that has already exited. MR-224 N1: recover-dead-host judges a pid only
  // in the place it was recorded in, so the lease is this process's own record (its place), with the dead pid; an old-format
  // record is refused PLACE_UNPROVEN before any removal (host-lease-n1-n6.test.mjs).
  const dead = spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8" });
  const lease = join(storage, "gateway-host.lock.json");
  const own = acquireHostLease(storage), record = JSON.parse(readFileSync(lease, "utf8"));
  own.release();
  writeFileSync(lease, JSON.stringify({ ...record, pid: Number(dead.stdout), nonce: "00000000-0000-4000-8000-000000000000" }), { mode: 0o600 });
  if (process.platform === "win32") {
    // MR-303 (finding D): on Windows the folder sync after the unlink is skipped by design (syncDirectory returns early on
    // win32, src/data.ts:281), so no step after the removal can fail and the EIO case cannot arise there. What M3 protects
    // still holds: the lease is removed, the result says so, and no write of any kind follows the unlink (the preload records
    // every write-class call after it). Linux and macOS keep the EIO case below.
    const trace = join(root, "after-unlink.txt");
    const w = spawnSync(process.execPath, ["--import", PRELOAD, OPS, "recover-dead-host", "--storage", storage], { encoding: "utf8", env: { ...process.env, M3_AFTER_UNLINK_TRACE: trace } });
    assert.equal(existsSync(lease), false, "the lease file was removed: " + w.stderr);
    assert.equal(w.status, 0, w.stderr + w.stdout);
    assert.equal(JSON.parse(w.stdout).status, "DEAD_HOST_LEASE_REMOVED", w.stdout);
    // MR-335: the one write after the lease unlink is the command's own takeover guard removal (MR-231 releaseGuard), named by
    // path; the lease and the guard are both gone. (Until 1e4eea3d the preload's trace writer re-entered itself and the swallowed
    // error skipped that removal, so this branch passed vacuously and left the guard behind.)
    const guard = join(storage, "gateway-host.lock.json.guard");
    assert.deepEqual(existsSync(trace) ? readFileSync(trace, "utf8").split("\n").filter(Boolean) : [], ["unlinkSync " + guard], "exactly the guard's removal follows the lease unlink");
    assert.equal(existsSync(guard), false, "the guard is gone");
    return;
  }
  const r = spawnSync(process.execPath, ["--import", PRELOAD, OPS, "recover-dead-host", "--storage", storage], { encoding: "utf8" });
  assert.equal(existsSync(lease), false, "the lease file was removed before the sync failed: " + r.stderr);
  assert.equal(r.status, 2, r.stderr + r.stdout);
  const refusal = JSON.parse(r.stderr.trim().split("\n").at(-1));
  assert.deepEqual([refusal.status, refusal.reason, refusal.errorReason], ["REFUSED", "FILE_UNAVAILABLE", "EIO"], r.stderr);
  assert.doesNotMatch(refusal.detail, /Nothing was changed/, "the lease is gone: " + refusal.detail);
  assert.match(refusal.detail, POSSIBLE, refusal.detail);
});

test("M3: completeRefusal on the ops commands: unproven buckets are 'possible' on a writing command, a write-class errno everywhere; a read-only command keeps 'nothing'", () => {
  const cases = [
    // [operation, error, possible?]
    ["revoke", errno("EACCES", "/cases/x/history.jsonl"), true],
    ["recover-dead-host", errno("ENOENT", "/cases/x/records/gateway-host.lock.json"), true],
    ["revoke", new TypeError("canary internal message"), true],
    ["relay-cancel", errno("EPERM", "/cases/x/history.jsonl"), true],
    ["inspect", errno("EIO", "/cases/x/history.jsonl"), true],
    ["verify", errno("ENOSPC", "/cases/x/snapshot/history.jsonl"), true],
    ["inspect", Object.assign(new Error("EDQUOT: canary"), { code: "EDQUOT", syscall: "write" }), true],
    ["inspect", errno("ENOENT", "/cases/x/history.jsonl"), false],
    ["verify", errno("EACCES", "/cases/x/snapshot/history.jsonl"), false],
    ["inspect", new TypeError("canary internal message"), false],
  ];
  for (const [operation, error, possible] of cases) {
    const r = completeRefusal(error, { operation, inputs: { historyFile: "/cases/x/history.jsonl", storage: "/cases/x/records" } });
    const label = operation + " " + (error.code ?? error.name) + ": " + r.detail;
    if (possible) { assert.match(r.detail, POSSIBLE, label); assert.doesNotMatch(r.detail, /\bNothing was\b/, label); }
    else assert.match(r.detail, /Nothing was (reported|verified)\./, label);
    assert.doesNotMatch(r.detail, /canary|\/cases\//, label + ": no system text or path");
  }
});
