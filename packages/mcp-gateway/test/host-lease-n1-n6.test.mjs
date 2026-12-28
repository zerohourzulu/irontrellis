// MR-224 (FABLE-CHECK-MR221-01 N1, N3, N5, N6): the place check reaches recover-dead-host; no raw file error where a refusal
// is meant; an unreadable place field never matches. Each refusal is asserted by its reason (code, reason, next step), with
// namespace imports and literal texts, so each case fails at the parent (4ecc526e) on behaviour.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import * as ops from "../dist/operations.js";
import * as seams from "#test-seams";
import { tracked } from "./support/tmp.mjs";

const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
const HOST_LEASE = seams.HOST_LEASE ?? {};
const OTHER_PLACE = "Wait for the recorded holder to finish. Its lease was written in another container, boot or namespace, or by an older gateway, or this machine has no readable machine id, so neither this start nor irontrellis-mcp-ops recover-dead-host can judge it. Once you have confirmed that the recorded holder has stopped, stop every gateway and operator command for this storage directory, delete gateway-host.lock.json from it, then start again.";
const PLACE_STEP = "Confirm on the machine, boot and container that wrote it that the recorded holder has stopped. Then stop every gateway and operator command for this storage directory, delete gateway-host.lock.json from it, and start again.";

async function storageOf(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "lease-n-")))), f = await setup(join(root, "case"));
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const storage = readGatewayConfig(f.configFile).storage;
  return { root, storage, configFile: f.configFile, lock: join(storage, "gateway-host.lock.json") };
}
function ownRecord(storage, lock) { const lease = ops.acquireHostLease(storage), record = JSON.parse(readFileSync(lock, "utf8")); lease.release(); return record; }
const gonePid = () => spawnSync(process.execPath, ["-e", "0"]).pid;
const plant = (lock, record) => { rmSync(lock, { force: true }); writeFileSync(lock, JSON.stringify(record), { mode: 0o600 }); return readFileSync(lock); };
/** TAKEN_OVER, or the refusal's code and (for HOST_ALREADY_OWNED) its next step. */
const outcome = (storage) => { try { ops.acquireHostLease(storage).release(); return "TAKEN_OVER"; } catch (error) { return error?.hostOwned?.nextStep ?? `${error?.code}: ${error?.message}`; } };

test("N1: recover-dead-host judges a pid only in its own place: a version-1 record or another place is refused PLACE_UNPROVEN with its step; its own place is removed", async (t) => {
  const { storage, configFile, lock } = await storageOf(t);
  const own = ownRecord(storage, lock), gone = gonePid();
  for (const [label, record] of [["version 1", { version: "irontrellis-gateway-host/1", host: hostname(), pid: gone, nonce: "nonce-n1-v1" }],
    ["another PID namespace", { ...own, pid: gone, nonce: "nonce-n1-ns", place: { ...own.place, pidNamespace: "pid:[1]" } }],
    ["another machine", { ...own, pid: gone, nonce: "nonce-n1-m", place: { ...own.place, machine: process.platform === "linux" ? "0".repeat(32) : "volume:1" } }]]) {
    const bytes = plant(lock, record);
    assert.throws(() => ops.recoverDeadHost(storage), (e) => e.code === "HOST_RECOVERY_UNVERIFIED" && e.reason === "PLACE_UNPROVEN", label);
    assert.deepEqual(readFileSync(lock), bytes, label + ": nothing removed");
    // The start refuses it with the same reason in its own words.
    assert.equal(outcome(storage), OTHER_PLACE, label + ": the start's next step");
    // The command prints its own next step.
    const r = spawnSync(process.execPath, [OPS, "recover-dead-host", "--storage", storage], { encoding: "utf8", timeout: 60_000 });
    assert.equal(r.status, 2, r.stdout + r.stderr);
    const line = JSON.parse(r.stderr.trim().split("\n").pop());
    assert.deepEqual([line.reason, line.errorReason, line.nextStep], ["HOST_RECOVERY_UNVERIFIED", "PLACE_UNPROVEN", PLACE_STEP], label + ": " + r.stderr);
  }
  if (process.platform === "linux") {
    // The same machine after a restart, or a copy of it: refused with the same code and reason, and what is known is said. What the
    // operator's statement then permits is in host-lease-earlier-boot.test.mjs.
    const boot = "00000000-0000-4000-8000-000000000000", bytes = plant(lock, { ...own, pid: gone, nonce: "nonce-n1-boot", started: "2020-01-01T00:00:00.000Z", identity: own.identity.replace(own.place.boot, boot), place: { ...own.place, boot } });
    const r = spawnSync(process.execPath, [OPS, "recover-dead-host", "--storage", storage], { encoding: "utf8", timeout: 60_000 }), line = JSON.parse(r.stderr.trim().split("\n").pop());
    assert.deepEqual([r.status, line.reason, line.errorReason], [2, "HOST_RECOVERY_UNVERIFIED", "PLACE_UNPROVEN"]); assert.equal(r.stdout, ""); assert.match(r.stderr, /"reason":"HOST_RECOVERY_UNVERIFIED"/);
    assert.match(line.detail, /from before this machine was last started, or from another machine that this one is a copy of or shares its image with\b/);
    assert.match(line.nextStep, /^Nothing was removed\. If this machine is a copy of another, or both were made from the same image, stop: /);
    assert.deepEqual(readFileSync(lock), bytes, "nothing removed");
  }
  plant(lock, { ...own, pid: gone, nonce: "nonce-n1-own" });
  assert.equal(ops.recoverDeadHost(storage).status, "DEAD_HOST_LEASE_REMOVED", "its own place: removed");
  assert.equal(existsSync(lock), false);
});

test("N3: a set-aside lease removed meanwhile, and a lease gone before the final check, refuse HOST_ALREADY_OWNED, never a raw file error", { skip: process.platform === "win32" && "the POSIX takeover (rename aside)" }, async (t) => {
  const { storage, lock } = await storageOf(t);
  const own = ownRecord(storage, lock);
  t.after(() => { delete HOST_LEASE.at; });
  // A: the aside disappears between the rename and the check (another start's leftover rule removed the ended lease).
  plant(lock, { ...own, pid: gonePid(), nonce: "nonce-n3-a" });
  HOST_LEASE.at = (point) => { if (point === "aside") for (const n of readdirSync(storage)) if (n.startsWith("gateway-host.lock.json.ended-")) unlinkSync(join(storage, n)); };
  let r;
  try { ops.acquireHostLease(storage).release(); r = "TAKEN_OVER"; } catch (error) { r = error?.code; }
  // Nothing to put back: this start refuses (another start may be taking the name), with the lease projection, not ENOENT.
  assert.equal(r, "HOST_ALREADY_OWNED", "no raw error");
  // B: the new lease is gone at the final check (removed by the test, standing in for a takeover that put another back).
  delete HOST_LEASE.at;
  rmSync(lock, { force: true });
  HOST_LEASE.at = (point) => { if (point === "created") unlinkSync(lock); };
  try { ops.acquireHostLease(storage).release(); r = "TAKEN_OVER"; } catch (error) { r = error?.code; }
  assert.equal(r, "HOST_ALREADY_OWNED", "the final check refuses, not ENOENT");
});

test("N5, N6: an unreadable place field never matches, not even an equal one; 'none' matches only where the platform has no such field", async (t) => {
  const { storage, lock } = await storageOf(t);
  const own = ownRecord(storage, lock);
  t.after(() => { delete HOST_LEASE.place; });
  const linux = { platform: "linux", machine: "a".repeat(32), boot: "00000000-0000-4000-8000-000000000001", pidNamespace: "pid:[4026531836]", timeNamespace: "time:[4026531834]" };
  const cases = [
    ["Linux, every field read", linux, "TAKEN_OVER"],
    ["Linux, a kernel without time namespaces ('none' on both sides)", { ...linux, timeNamespace: "none" }, "TAKEN_OVER"],
    ["Linux, an unreadable time namespace on both sides", { ...linux, timeNamespace: "unreadable" }, OTHER_PLACE],
    ["Linux, an unreadable machine id on both sides", { ...linux, machine: "unreadable" }, OTHER_PLACE],
    ["Linux, /proc of another PID namespace (pid namespace unreadable)", { ...linux, pidNamespace: "unreadable" }, OTHER_PLACE],
    ["Linux, a machine id of 'none'", { ...linux, machine: "none" }, OTHER_PLACE],
    ["macOS, the platform only", { platform: "darwin", machine: "none", boot: "none", pidNamespace: "none", timeNamespace: "none" }, "TAKEN_OVER"],
    ["Windows, the machine (volume) and 'none' where it has no such field", { platform: "win32", machine: "volume:7", boot: "none", pidNamespace: "none", timeNamespace: "none" }, "TAKEN_OVER"],
    ["Windows, an unreadable machine (volume)", { platform: "win32", machine: "unreadable", boot: "none", pidNamespace: "none", timeNamespace: "none" }, OTHER_PLACE],
  ];
  for (const [label, place, expected] of cases) {
    HOST_LEASE.place = place;
    const bytes = plant(lock, { ...own, pid: gonePid(), nonce: "nonce-n5", place });
    const got = outcome(storage);
    assert.equal(got, expected, label);
    if (expected !== "TAKEN_OVER") assert.deepEqual(readFileSync(lock), bytes, label + ": untouched");
  }
});
