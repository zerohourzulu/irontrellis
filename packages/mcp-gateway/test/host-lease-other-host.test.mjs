// A lease written under another host name: a container or pod that was replaced (each new one has a new host name), another
// machine, or this machine before its name changed. Neither a start nor recover-dead-host can judge its process id, so neither
// ever removes it. Both name the same way out, which also works when that host is gone, and say what to check first.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import * as ops from "../dist/operations.js";
import { tracked } from "./support/tmp.mjs";

const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
/** What the owner checks, then does, in this order. */
const WAY_OUT = /If that host is gone \(a container or pod that was replaced.*make sure where it ran that the recorded holder has stopped.*Then stop every gateway and operator command for this storage directory, on every machine and in every container that can reach it, delete gateway-host\.lock\.json from it, then start again\.$/;
async function made(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "lease-host-")))), f = await setup(join(root, "case"));
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const { storage } = readGatewayConfig(f.configFile), lock = join(storage, "gateway-host.lock.json");
  const lease = ops.acquireHostLease(storage), own = JSON.parse(readFileSync(lock, "utf8")); lease.release();
  const plant = (change) => { writeFileSync(lock, JSON.stringify({ ...own, nonce: "nonce-other-host", ...change }), { mode: 0o600 }); return readFileSync(lock); };
  return { storage, lock, plant, ended: spawnSync(process.execPath, ["-e", "0"]).pid };
}
const command = (storage, ...more) => { const r = spawnSync(process.execPath, [OPS, "recover-dead-host", "--storage", storage, ...more], { encoding: "utf8", timeout: 60_000 }); return { status: r.status, stdout: r.stdout, stderr: r.stderr, line: JSON.parse((r.stderr.trim() || r.stdout.trim()).split("\n").pop()) }; };

test("a lease of a host that is gone: the start and recover-dead-host keep it and name one way out, and that way works", async (t) => {
  const f = await made(t), bytes = f.plant({ host: "container-01", pid: f.ended });
  assert.throws(() => ops.acquireHostLease(f.storage), (e) => { assert.equal(e.code, "HOST_ALREADY_OWNED"); assert.equal(e.hostOwned.holder.host, "container-01"); assert.match(e.hostOwned.nextStep, WAY_OUT); return true; });
  for (const flags of [[], ["--confirm-all-stopped"], ["--confirm-all-stopped", "--lock", "00000000"]]) {
    const r = command(f.storage, ...flags);
    assert.deepEqual([r.status, r.line.reason, r.line.errorReason], [2, "HOST_RECOVERY_UNVERIFIED", "PLACE_UNPROVEN"], JSON.stringify(r));
    assert.match(r.stderr, /"reason":"HOST_RECOVERY_UNVERIFIED"/); assert.equal(r.stdout, "");
    assert.ok(r.line.detail.includes(`process ${f.ended} on container-01`), r.line.detail);
    assert.match(r.line.nextStep, WAY_OUT); assert.doesNotMatch(JSON.stringify(r.line), /\.\.\./, "nothing of it is cut off");
    assert.deepEqual(readFileSync(f.lock), bytes, "the lease is untouched");
  }
  unlinkSync(f.lock); ops.acquireHostLease(f.storage).release();
});

test("a holder that runs under another host name is never judged by its process id here: whether that id is free or taken, it is kept", async (t) => {
  const f = await made(t);
  for (const pid of [process.pid, f.ended]) {
    const bytes = f.plant({ host: "container-01", pid });
    assert.throws(() => ops.acquireHostLease(f.storage), { code: "HOST_ALREADY_OWNED" });
    assert.throws(() => ops.recoverDeadHost(f.storage, { confirmAllStopped: true }), { code: "HOST_RECOVERY_UNVERIFIED", reason: "PLACE_UNPROVEN" });
    assert.deepEqual(readFileSync(f.lock), bytes);
  }
  f.plant({ pid: f.ended }); assert.equal(ops.recoverDeadHost(f.storage).status, "DEAD_HOST_LEASE_REMOVED", "contrast: under this host's own name the ended holder is proven");
});

test("a host name that cannot be shown is not echoed by recover-dead-host", async (t) => {
  const f = await made(t); f.plant({ host: "a/b c", pid: f.ended });
  assert.throws(() => ops.recoverDeadHost(f.storage), (e) => { assert.match(e.detail, /on a host whose name is not shown/); assert.doesNotMatch(e.detail, /a\/b c/); return true; });
});
