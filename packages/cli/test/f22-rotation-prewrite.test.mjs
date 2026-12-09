// MR-190 item 5 (MR-183's rule, the Coordinator's ruling 2026-11-29T18:20:32Z): a rotation refusal says "Nothing was changed."
// only for a code proven to be raised before any write. Each case runs the real command, refuses, and compares the whole case
// tree (every name with its kind, size, inode and modification time, the per-user state directory included) before and after.
// Each has a contrast: the same command, the cause removed, writes, and the same comparison sees the change, so the check can
// fail on a write.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { runBounded } from "./support/bounded-child.mjs";
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));

function caseRoot(t, name) {
  const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f22-prewrite-" + name + "-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "home"), { mode: 0o700 });
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", IRONTRELLIS_HOME: join(root, "home") };
  const run = (...args) => spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", env, input: "" }, 60_000);
  return { root, history: join(root, "case", "h.jsonl"), run };
}
/**
 * Every name under the root: a file with its size, inode, modification time and sha256; a directory with its inode (MR-183's
 * criterion: names, sizes and inodes; files' times and contents too). A directory's own modification time is left out: the
 * writer lock is created and removed beside the history on every write attempt, which moves it and changes no file.
 */
function treeState(dir) {
  const out = [];
  const walk = (d, rel) => {
    for (const name of readdirSync(d).sort()) {
      // f25 (P4): the operator-record store, the cache and the briefing reports under the IronTrellis home are not files of
      // the history; a refusal's record there is not a write the effect sentence speaks of.
      if (/^(operator-records|operator-state\.json|briefings)$/.test(name)) continue;
      const p = join(d, name), st = lstatSync(p, { bigint: true });
      if (st.isDirectory()) { out.push([rel + name, "d", String(st.ino)]); walk(p, rel + name + "/"); continue; }
      out.push([rel + name, st.isSymbolicLink() ? "l" : "f", String(st.size), String(st.ino), String(st.mtimeNs), st.isFile() ? createHash("sha256").update(readFileSync(p)).digest("hex") : ""]);
    }
  };
  walk(dir, "");
  return out;
}
const refusal = (r) => JSON.parse(r.stdout).error;

test("owner rotate-key --next-key <missing file>: NEXT_KEY_NOT_FOUND writes nothing; the rotation with the file writes", (t) => {
  const c = caseRoot(t, "next-key-missing");
  mkdirSync(join(c.root, "case"), { mode: 0o700 });
  assert.equal(c.run("init", "--history", c.history, "--json").status, 0);
  const before = treeState(c.root);
  const r = c.run("owner", "rotate-key", "--next-key", join(c.root, "absent.json"), "--history", c.history, "--json");
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.equal(refusal(r).code, "NEXT_KEY_NOT_FOUND");
  assert.deepEqual(treeState(c.root), before, "nothing under the case or the state directory was written");
  assert.equal(refusal(r).outcome, "Nothing was changed.");
  // Contrast: with the committed next-key file the rotation runs, and the comparison sees the writes.
  assert.equal(c.run("owner", "rotate-key", "--history", c.history, "--json").status, 0);
  assert.notDeepEqual(treeState(c.root), before, "the contrast wrote, and the comparison saw it");
});

test("owner rotate-key with the committed next-key file away: KEY_UNAVAILABLE {NEXT_KEY_REQUIRED} writes nothing; with the file back it writes", (t) => {
  const c = caseRoot(t, "next-key-away");
  mkdirSync(join(c.root, "case"), { mode: 0o700 });
  assert.equal(c.run("init", "--history", c.history, "--json").status, 0);
  const next = c.history + ".owner-next-key.json", away = join(c.root, "away.json");
  renameSync(next, away);
  const before = treeState(c.root);
  const r = c.run("owner", "rotate-key", "--history", c.history, "--json");
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual([refusal(r).code, refusal(r).context?.reason], ["KEY_UNAVAILABLE", "NEXT_KEY_REQUIRED"]);
  assert.deepEqual(treeState(c.root), before, "nothing under the case or the state directory was written");
  assert.equal(refusal(r).outcome, "Nothing was changed.");
  renameSync(away, next);
  const restored = treeState(c.root);
  assert.equal(c.run("owner", "rotate-key", "--history", c.history, "--json").status, 0);
  assert.notDeepEqual(treeState(c.root), restored, "the contrast wrote, and the comparison saw it");
});

test("owner commit-next-key on keys that already committed: TRANSITION_REJECTED {COMMITMENT_EXISTS} writes nothing; on keys without a commitment it writes", (t) => {
  const c = caseRoot(t, "commitment-exists");
  mkdirSync(join(c.root, "case"), { mode: 0o700 });
  assert.equal(c.run("init", "--history", c.history, "--json").status, 0);
  const before = treeState(c.root);
  const r = c.run("owner", "commit-next-key", "--history", c.history, "--json");
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual([refusal(r).code, refusal(r).context?.reason], ["TRANSITION_REJECTED", "COMMITMENT_EXISTS"]);
  assert.deepEqual(treeState(c.root), before, "nothing under the case or the state directory was written");
  assert.equal(refusal(r).outcome, "Nothing was changed.");
  // Contrast: a history without a commitment takes one, and the comparison sees the writes.
  const other = caseRoot(t, "commitment-none");
  mkdirSync(join(other.root, "case"), { mode: 0o700 });
  assert.equal(other.run("init", "--no-next-key", "--reason", "f22 contrast", "--history", other.history, "--json").status, 0);
  const otherBefore = treeState(other.root);
  assert.equal(other.run("owner", "commit-next-key", "--history", other.history, "--json").status, 0);
  assert.notDeepEqual(treeState(other.root), otherBefore, "the contrast wrote, and the comparison saw it");
});

/** An asynchronous child: the fake witness answers from this process's event loop. MR-475 item 3: bound to the test (killed with
 * its process group past 120 s; the wait then rejects naming the command). */
const runAsync = (env, args) => runBounded(process.execPath, [BIN, ...args], { env, stdio: ["ignore", "pipe", "pipe"] })
  .then(({ code, stdout, stderr }) => ({ status: code, stdout, stderr }));

test("owner rotate-key with a bound witness down: WITNESS_UNAVAILABLE {ROTATION_NEEDS_WITNESSES} is not proven pre-write (a file changes), so it says files may have been written", async (t) => {
  const { startFakeWitness } = await import("../../core/test/helpers/fake-witness.mjs");
  const witness = await startFakeWitness({ name: "f22-prewrite", seed: 2290 });
  t.after(() => witness.close());
  const c = caseRoot(t, "witness-down");
  mkdirSync(join(c.root, "case"), { mode: 0o700 });
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", IRONTRELLIS_HOME: join(c.root, "home") };
  assert.equal((await runAsync(env, ["init", "--history", c.history, "--json"])).status, 0);
  const add = await runAsync(env, ["witness", "add", witness.url, "--verifier-key", witness.verifierKey, "--mode", "sync", "--history", c.history, "--json"]);
  assert.equal(add.status, 0, add.stdout + add.stderr);
  await witness.close();
  const before = treeState(c.root);
  const r = await runAsync(env, ["owner", "rotate-key", "--history", c.history, "--json"]);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  const error = JSON.parse(r.stdout).error;
  assert.deepEqual([error.code, error.context?.reason], ["WITNESS_UNAVAILABLE", "ROTATION_NEEDS_WITNESSES"]);
  assert.match(error.message, /rotation needs every bound witness; retry, or rotate with --emergency/);
  // The evidence that keeps it "possible": the refusal path changes a file (the witness state beside the history).
  const changed = treeState(c.root).filter((row) => !before.some((old) => JSON.stringify(old) === JSON.stringify(row))).map((row) => row[0]);
  t.diagnostic("changed by the refusal: " + JSON.stringify(changed));
  assert.ok(changed.length > 0, "the refusal path writes, so it cannot say nothing was changed");
  assert.equal(error.outcome, "Some files may have been written; check irontrellis owner status.");
});
