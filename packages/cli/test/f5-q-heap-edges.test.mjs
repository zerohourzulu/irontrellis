// The early refusal at 1.0 of the measured need, per measured route (SPEC-HEAP-SELF-RAISE-05 T24; first the Coordinator's ruling
// 20261123T015117Z): on the 10 MiB fixture, just above the receipts' own 10 MiB point, a heap limit one MiB below the route's
// need is refused before anything is opened or written, and at the need the write completes. owner rotate-key, witness add,
// owner recover (on the fixture with recovery turned on) and revoke. The --max-old-space-size values are the need minus this
// Node's young generation (probed), so the limits are exact; an operator's own flag means the start-up step never restarts (R10).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { runBounded } from "./support/bounded-child.mjs";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { baseHistory, copyFixture, MiB } from "../../core/test/support/f5-fixture.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";

const { ownerWriteHeapNeedMiB } = await import("../dist/history.js");
const heap = await import("@ramex-labs/irontrellis/internal-memory/heap-start");
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" };
// Async: the fake witness answers from this process's event loop. MR-475 item 3: bound to the test (killed with its process
// group past 120 s; the wait then rejects naming the command).
const run = (node, args, extraEnv = {}) => runBounded(process.execPath, [...node, BIN, ...args], { env: { ...env, ...extraEnv }, stdio: ["ignore", "pipe", "pipe"] })
  .then(({ code, signal, stdout, stderr }) => ({ code, signal, stdout, stderr }));
const heapLimitMiB = (oldSpaceMiB) => Math.floor(Number(spawnSync(process.execPath, ["--max-old-space-size=" + oldSpaceMiB, "-p",
  "require('node:v8').getHeapStatistics().heap_size_limit"], { encoding: "utf8" }).stdout.trim()) / 2 ** 20);
const listing = (dir) => readdirSync(dir).sort().map((name) => { const s = statSync(join(dir, name)); return [name, s.size, s.mtimeMs, createHash("sha256").update(readFileSync(join(dir, name))).digest("hex")]; });

test("each measured route's need: one MiB below it is refused with nothing written, at it the write runs (10 MiB fixture)", async (t) => {
  let clock = Date.now();
  const dir = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-q-edge-")));
  const { historyFile } = await baseHistory(join(dir, "base"), 10 * MiB, { now: () => (clock += 1) });
  // This fixture is about 10 MiB (10,558,176 bytes here; the receipts' point is 10,486,718): the need comes from the segment.
  assert.ok(Math.abs(statSync(historyFile).size - heap.MEASURED_HEAP_POINTS["owner rotate-key"][0].historyBytes) < MiB / 4);
  // owner recover needs recovery turned on: one rotation with a recovery policy, at Node's default heap (outside the edges).
  copyFixture(join(dir, "base"), join(dir, "base-r"));
  const policy = join(dir, "recovery-policy.json");
  writeFileSync(policy, JSON.stringify({ threshold: 1, recovery: "COMMITTED_NEXT_KEYS" }) + "\n");
  const on = await run([], ["owner", "rotate-key", "--owner-policy", policy, "--reason", "turn recovery on for the edge test", "--history", join(dir, "base-r", "history.jsonl"), "--json"], { IRONTRELLIS_HOME: join(dir, "home-setup") });
  assert.equal(on.code, 0, on.stdout + on.stderr);
  const spki = generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" });
  const newNext = "0x" + spki.subarray(spki.length - 32).toString("hex");
  const young = heapLimitMiB(64) - 64;
  const witness = await startFakeWitness({ name: "f5-q-edge", seed: 919 });
  t.after(() => witness.close());
  const cases = [
    { command: "owner rotate-key", base: "base", args: () => ["owner", "rotate-key"], ran: (v) => v.rotated === true },
    { command: "witness add", base: "base", args: () => ["witness", "add", witness.url, "--verifier-key", witness.verifierKey, "--mode", "sync"], ran: (v) => v.error === undefined },
    { command: "owner recover", base: "base-r", args: (h) => ["owner", "recover", "--next-key", h + ".owner-next-key.json", "--new-next-public-key", newNext, "--reason", "edge test", "--yes"], ran: (v) => v.recovered === true },
    { command: "revoke", base: "base", args: () => ["revoke", "grow:1"], ran: (v) => typeof v.recorded === "string" && v.recorded.startsWith("revocation of") },
  ];
  for (const [i, c] of cases.entries()) {
    const sub = join(dir, "copy-" + i), copy = copyFixture(join(dir, c.base), sub);
    const need = ownerWriteHeapNeedMiB(statSync(copy).size, c.command);
    assert.equal(need, heap.ownerWriteHeapNeedMiB(statSync(copy).size, c.command), c.command + ": the CLI's need is the core function's");
    const at = need - young, below = at - 1;
    assert.deepEqual([heapLimitMiB(below), heapLimitMiB(at)], [need - 1, need], c.command + ": the flags give limits one MiB below and at the need");
    const before = listing(sub);
    const home = { IRONTRELLIS_HOME: join(dir, "home-" + i) };
    const refused = await run(["--max-old-space-size=" + below], [...c.args(copy), "--history", copy, "--json"], home);
    assert.notEqual(refused.code, 0, refused.stdout + refused.stderr);
    const error = JSON.parse(refused.stdout).error;
    assert.equal(error.code, "OWNER_WRITE_HEAP_TOO_SMALL", refused.stdout + refused.stderr);
    assert.match(error.message, new RegExp("needs about " + need + " MiB of JavaScript heap \\(measured for this command: [^)]*\\) and this process allows " + (need - 1) + " MiB\\. IronTrellis did not raise the limit itself: the heap limit was set with --max-old-space-size \\(in NODE_OPTIONS or on the node command line\\), and your setting is kept\\. Nothing was written\\. Run again with NODE_OPTIONS=--max-old-space-size=" + heap.suggestedOldSpaceMiB(need) + " \\(MiB of heap\\) on a machine with about " + heap.expectedPeakMemoryMiB(heap.suggestedOldSpaceMiB(need)) + " MiB of memory free for it\\.$"));
    assert.deepEqual(listing(sub), before, c.command + ": the history and every side file are unchanged");
    const ran = await run(["--max-old-space-size=" + at], [...c.args(copy), "--history", copy, "--json"], home);
    assert.equal(ran.code, 0, c.command + " at the need: " + ran.stdout + ran.stderr);
    assert.ok(c.ran(JSON.parse(ran.stdout)), ran.stdout);
  }
});

test("the CLI's need is the core function at every route and size; an unmeasured write is never below a measured route", () => {
  for (const mib of [1, 10, 55, 100, 300, 557, 800]) {
    const bytes = mib * MiB;
    for (const command of ["owner rotate-key", "witness add", "owner recover", "revoke", "anchor", "repin", "upgrade", "agent create", undefined]) {
      assert.equal(ownerWriteHeapNeedMiB(bytes, command), heap.ownerWriteHeapNeedMiB(bytes, command), String(command) + " at " + mib);
    }
    for (const command of ["anchor", "repin", "upgrade", "agent create", undefined])
      for (const route of ["owner rotate-key", "witness add", "owner recover", "revoke"]) assert.ok(ownerWriteHeapNeedMiB(bytes, command) >= ownerWriteHeapNeedMiB(bytes, route), String(command) + " vs " + route + " at " + mib);
  }
});
