// MR-185 (f22, the Coordinator's ruling 2026-11-29T16:35:36Z): an authored refusal detail never interpolates a path. The
// path moves to a named field (path, target, storageDirectory, leaseDirectory) that the output step renders as its own quoted
// JSON value, so the operator keeps the full path and the detail is judged alone. Before this change the detail named the path
// ("<dir> already exists; ...") and there was no field: each test fails at 9d0ab8ac on behaviour.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import { GatewayError } from "../dist/data.js";
import { writeOpsRefusal } from "../dist/ops-refusal-output.js";
import { tracked } from "./support/tmp.mjs";

const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));

test("snapshot into a directory that exists: the target is a named field with the full path; the detail names no path", async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "f22-fields-"))));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const f = await setup(join(root, "case"));
  await f.owner.close();
  const config = readGatewayConfig(f.configFile);
  const parent = join(root, "snaps");
  mkdirSync(parent, { mode: 0o700 });
  const target = join(parent, "exists");
  mkdirSync(target, { mode: 0o700 });
  const child = spawnSync(process.execPath, [OPS, "snapshot", "--history", config.historyFile, "--storage", config.storage, "--directory", target], { encoding: "utf8" });
  assert.equal(child.status, 2, child.stderr);
  const printed = JSON.parse(child.stderr.trim().split("\n").at(-1));
  assert.equal(printed.reason, "SNAPSHOT_TARGET_INVALID", child.stderr);
  assert.equal(printed.target, target, "the full path, as its own value");
  assert.ok(!printed.detail.includes(target) && !printed.detail.includes(root), printed.detail);
  assert.match(printed.detail, /^the target already exists; a snapshot is written to a new directory\./);
});

test("the output step renders every named field beside the detail, and the detail alone carries the explanation", async () => {
  const { withFields } = await import("../dist/data.js");
  assert.equal(typeof withFields, "function", "data.js exports withFields (MR-185)");
  let err = "";
  const stderr = new Writable({ write(chunk, _e, cb) { err += chunk; cb(); } });
  const error = withFields(new GatewayError("HOST_NOT_OWNED", false, "gateway.json now names another storage directory than the one the lease held covers. Nothing was packed."),
    { storageDirectory: "/srv/case/records-new", leaseDirectory: "/srv/case/records" });
  await writeOpsRefusal(error, { command: "pack", usage: "", snapshotDiagnostic: undefined, snapshotCompleted: false, stdout: stderr, stderr, setExitCode: () => {} });
  const printed = JSON.parse(err.trim().split("\n").at(-1));
  assert.equal(printed.storageDirectory, "/srv/case/records-new");
  assert.equal(printed.leaseDirectory, "/srv/case/records");
  assert.ok(!/\/srv\//.test(printed.detail), printed.detail);
  // The fields are not enumerable on the error: nothing else (an MCP client's publicError, a log) picks them up by accident.
  assert.deepEqual(Object.keys(error).includes("refusalFields"), false);
});

test("pack and reconcile-fenced on a per-call gateway: the next step says that they are not for it, not that gateway.json names the wrong history", async () => {
  const { requireAttemptConfig } = await import("../dist/config.js");
  let refused, err = "";
  try { requireAttemptConfig({ mode: "per-call" }, true); } catch (error) { refused = error; }
  assert.equal(refused?.code, "PROFILE_MISMATCH");
  const stderr = new Writable({ write(chunk, _e, cb) { err += chunk; cb(); } });
  await writeOpsRefusal(refused, { command: "pack", usage: "", snapshotDiagnostic: undefined, snapshotCompleted: false, stdout: stderr, stderr, setExitCode: () => {} });
  const printed = JSON.parse(err.trim().split("\n").at(-1));
  assert.match(printed.detail, /works on a gateway of mode "exactly-once"/);
  assert.match(printed.nextStep, /^Nothing is to be done here: a gateway of mode "per-call" has no exactly-once jobs/);
});
