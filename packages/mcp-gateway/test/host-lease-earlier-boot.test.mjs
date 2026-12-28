// After a restart of the machine the lease of a gateway that was running stays, and only the operator can say that nothing uses
// the storage directory any more. recover-dead-host then shows what is known, asks for that statement, and removes the lease only
// when everything it records but the boot id is this machine's own. No start ever does. Linux: only there is a boot id recorded.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import * as ops from "../dist/operations.js";
import * as seams from "#test-seams";
import { tracked } from "./support/tmp.mjs";

const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url)), HOST_LEASE = seams.HOST_LEASE ?? {};
const LINUX = { skip: process.platform !== "linux" && "Linux: only there does a lease record the boot it was written in" };
const EARLIER = "00000000-0000-4000-8000-000000000000";
const STATEMENT = "No gateway, operator command or maintenance tool uses this storage directory, on this machine or on any other that can reach it.";
async function made(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "lease-boot-")))), f = await setup(join(root, "case"));
  t.after(async () => { for (const k of ["at", "place"]) delete HOST_LEASE[k]; try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const { storage, historyFile } = readGatewayConfig(f.configFile), lock = join(storage, "gateway-host.lock.json");
  const lease = ops.acquireHostLease(storage), own = JSON.parse(readFileSync(lock, "utf8")); lease.release();
  const booted = Number(/^btime (\d+)$/m.exec(readFileSync("/proc/stat", "utf8"))[1]) * 1000;
  /** The record this machine's own gateway left before the machine was last started. */
  const earlier = { ...own, pid: spawnSync(process.execPath, ["-e", "0"]).pid, nonce: "nonce-earlier-boot", started: new Date(booted - 3_600_000).toISOString(),
    identity: own.identity.replace(own.place.boot, EARLIER), place: { ...own.place, boot: EARLIER } };
  const plant = (record) => { rmSync(lock, { force: true }); writeFileSync(lock, JSON.stringify(record), { mode: 0o600 }); return readFileSync(lock); };
  /** The short value the refusal without the flag prints for the lease that is there (its file's SHA-256, 8 digits). */
  const value = () => createHash("sha256").update(readFileSync(lock)).digest("hex").slice(0, 8);
  const refusal = (options) => { try { return { removed: ops.recoverDeadHost(storage, options) }; } catch (error) { return error; } };
  return { storage, historyFile, lock, own, earlier, booted, plant, refusal, value, confirm: () => ({ confirmAllStopped: true, lock: value() }) };
}
const command = (storage, ...more) => { const r = spawnSync(process.execPath, [OPS, "recover-dead-host", "--storage", storage, ...more], { encoding: "utf8", timeout: 60_000 }); return { status: r.status, stdout: r.stdout, stderr: r.stderr, line: JSON.parse(r.status === 0 ? r.stdout : r.stderr.trim().split("\n").pop()) }; };
/** What the command prints when it keeps the lease: nothing on standard output, and the reason on standard error. */
const KEPT = /"reason":"HOST_RECOVERY_UNVERIFIED"/;

test("a lease from before the machine was last started: shown and kept without the statement, removed with it, and the gateway starts again", LINUX, async (t) => {
  const f = await made(t), bytes = f.plant(f.earlier), history = readFileSync(f.historyFile);
  const thisBoot = new Date(f.booted).toISOString();
  const asked = command(f.storage);
  assert.deepEqual([asked.status, asked.line.reason, asked.line.errorReason], [2, "HOST_RECOVERY_UNVERIFIED", "PLACE_UNPROVEN"], JSON.stringify(asked));
  assert.match(asked.stderr, KEPT); assert.equal(asked.stdout, "");
  const text = JSON.stringify(asked.line), at = ["process " + f.earlier.pid, "started " + f.earlier.started, "last started " + thisBoot, "from another machine that this one is a copy of or shares its image with", "If this machine is a copy of another, or both were made from the same image, stop", STATEMENT, "--confirm-all-stopped --lock " + f.value()].map((part) => text.indexOf(part));
  assert.ok(at.every((n, i) => n > (at[i - 1] ?? 0)), "the process, its start, this machine's start and the warning come before the statement, and the value last: " + at + " " + text);
  assert.doesNotMatch(text, /\.\.\./, "nothing of it is cut off");
  assert.deepEqual(readFileSync(f.lock), bytes, "nothing removed without the statement");
  const done = command(f.storage, "--confirm-all-stopped", "--lock", f.value());
  assert.deepEqual({ status: done.status, line: done.line }, { status: 0, line: { status: "EARLIER_BOOT_LEASE_REMOVED", holder: { pid: f.earlier.pid, started: f.earlier.started }, machineStarted: thisBoot, confirmed: STATEMENT, historyChanged: false, authorityChanged: false } });
  assert.deepEqual(readdirSync(f.storage).filter((n) => n.startsWith("gateway-host")), [], "no lease, guard or set-aside file is left");
  assert.deepEqual(readFileSync(f.historyFile), history, "the history is as it was");
  ops.acquireHostLease(f.storage).release();
});

test("a start never removes or takes over a lease from an earlier boot; it names the command that can", LINUX, async (t) => {
  const f = await made(t), bytes = f.plant(f.earlier);
  const namesTheCommand = (e) => {
    assert.equal(e.code, "HOST_ALREADY_OWNED"); assert.match(e.hostOwned.nextStep, /If this machine is a copy of another, or was made from the same image as one that uses this storage directory, stop\. Otherwise run `irontrellis-mcp-ops recover-dead-host /); return true;
  };
  for (let n = 0; n < 2; n += 1) assert.throws(() => ops.acquireHostLease(f.storage), namesTheCommand);
  assert.deepEqual(readFileSync(f.lock), bytes);
});

test("the statement settles the boot id only: any second difference keeps the lease", LINUX, async (t) => {
  const f = await made(t), place = (change) => ({ ...f.earlier, place: { ...f.earlier.place, ...change } }), { identity: _i, place: _p, ...bare } = f.earlier;
  for (const [label, record] of [
    ["another machine", place({ machine: "0".repeat(32) })], ["another PID namespace", place({ pidNamespace: "pid:[1]" })], ["another time namespace", place({ timeNamespace: "time:[1]" })],
    ["another platform", place({ platform: "win32" })], ["a boot id that was not recorded", place({ boot: "none" })], ["a boot id that could not be read", place({ boot: "unreadable" })], ["an empty boot id", place({ boot: "" })],
    ["another host name", { ...f.earlier, host: "another-host" }], ["another account", { ...f.earlier, account: "somebody-else" }], ["no account", { ...f.earlier, account: "" }],
    ["a process identity of a third boot", { ...f.earlier, identity: f.earlier.identity.replace(EARLIER, "11111111-1111-4111-8111-111111111111") }],
    ["a process that started after this machine did", { ...f.earlier, started: f.own.started }], ["a start that is no time", { ...f.earlier, started: "yesterday" }], ["a start in the right shape that is no real date", { ...f.earlier, started: "2026-13-45T99:99:99Z" }],
    ["no place", bare], ["the first record format", { version: "irontrellis-gateway-host/1", host: f.earlier.host, pid: f.earlier.pid, nonce: f.earlier.nonce }],
  ]) {
    const bytes = f.plant(record), e = f.refusal(f.confirm());
    assert.equal(e.code, "HOST_RECOVERY_UNVERIFIED", label + ": " + JSON.stringify(e));
    if (label !== "another host name") assert.equal(e.reason, "PLACE_UNPROVEN", label);
    assert.deepEqual(readFileSync(f.lock), bytes, label + ": the lease is untouched");
  }
  for (const boot of ["unreadable", "none"]) {
    const bytes = f.plant(f.earlier); HOST_LEASE.place = { ...f.own.place, boot };
    const e = f.refusal(f.confirm()); delete HOST_LEASE.place;
    assert.deepEqual([e.code, e.reason], ["HOST_RECOVERY_UNVERIFIED", "PLACE_UNPROVEN"], "this machine's own boot id is " + boot); assert.deepEqual(readFileSync(f.lock), bytes);
  }
  f.plant(f.earlier); assert.equal(f.refusal(f.confirm()).removed?.status, "EARLIER_BOOT_LEASE_REMOVED", "contrast: only the boot id differs");
});

test("nobody confirms a lease before having seen it: without the value it is shown and kept, with a wrong or an older one it is kept", LINUX, async (t) => {
  const f = await made(t), bytes = f.plant(f.earlier), value = f.value();
  const missing = command(f.storage, "--confirm-all-stopped");
  assert.deepEqual([missing.status, missing.line.reason, missing.line.errorReason], [2, "HOST_RECOVERY_UNVERIFIED", "PLACE_UNPROVEN"]);
  assert.match(missing.stderr, KEPT); assert.equal(missing.stdout, "");
  assert.ok(missing.line.detail.includes("process " + f.earlier.pid) && missing.line.nextStep.includes(STATEMENT) && missing.line.nextStep.includes("--lock " + value), JSON.stringify(missing.line));
  for (const wrong of ["00000000", value.slice(0, 7), value.toUpperCase() + "0", ""]) {
    const e = f.refusal({ confirmAllStopped: true, lock: wrong });
    assert.deepEqual([e.code, e.reason], ["HOST_RECOVERY_UNVERIFIED", "LEASE_CHANGED"], wrong); assert.match(e.detail, /value given with --lock/);
  }
  const typed = command(f.storage, "--confirm-all-stopped", "--lock", "00000000");
  assert.match(typed.line.nextStep, /Run recover-dead-host without --confirm-all-stopped and --lock/); assert.ok(!JSON.stringify(typed.line).includes(value), "the right value is not given away with a wrong one");
  assert.deepEqual(readFileSync(f.lock), bytes);
  // Another earlier-boot lease than the one that was shown.
  const other = f.plant({ ...f.earlier, nonce: "nonce-another-earlier-boot" });
  assert.equal(f.refusal({ confirmAllStopped: true, lock: value }).reason, "LEASE_CHANGED"); assert.deepEqual(readFileSync(f.lock), other);
  // The value settles nothing else: with an empty lease file, or without the statement, it is refused.
  writeFileSync(f.lock, ""); assert.equal(f.refusal({ confirmAllStopped: true, lock: value }).reason, "LEASE_CHANGED"); assert.equal(existsSync(f.lock), true);
  assert.equal(command(f.storage, "--lock", value).line.reason, "USAGE");
  assert.equal(f.refusal({ confirmAllStopped: true }).removed?.status, "UNFINISHED_LEASE_REMOVED", "contrast: the empty lease file is removed as before, without a value");
});

test("a start in between keeps its lease: the command refuses and removes nothing; while it works no start gets in", LINUX, async (t) => {
  const f = await made(t); f.plant(f.earlier);
  const live = { ...f.own, pid: process.pid, nonce: "nonce-started-meanwhile" };
  HOST_LEASE.at = (point) => { if (point === "earlier-boot-judged") f.plant(live); };
  const e = f.refusal(f.confirm()); delete HOST_LEASE.at;
  assert.deepEqual([e.code, e.reason], ["HOST_RECOVERY_UNVERIFIED", "LEASE_CHANGED"], JSON.stringify(e));
  assert.equal(JSON.parse(readFileSync(f.lock, "utf8")).nonce, "nonce-started-meanwhile", "the new lease is at its name");
  assert.deepEqual(readdirSync(f.storage).filter((n) => n.startsWith("gateway-host")), ["gateway-host.lock.json"]);
  f.plant(f.earlier); let start;
  HOST_LEASE.at = (point) => { if (point === "earlier-boot-judged") { delete HOST_LEASE.at; try { ops.acquireHostLease(f.storage).release(); start = "STARTED"; } catch (error) { start = error.code; } } };
  assert.equal(f.refusal(f.confirm()).removed?.status, "EARLIER_BOOT_LEASE_REMOVED"); assert.equal(start, "HOST_ALREADY_OWNED");
  assert.equal(existsSync(f.lock), false);
  f.plant(f.earlier); HOST_LEASE.at = (point) => { if (point === "earlier-boot-judged") rmSync(f.lock); };
  const gone = f.refusal(f.confirm()); delete HOST_LEASE.at;
  assert.deepEqual([gone.code, gone.reason], ["HOST_RECOVERY_UNVERIFIED", "LEASE_CHANGED"], "a lease removed by someone else is not reported as removed here");
});
