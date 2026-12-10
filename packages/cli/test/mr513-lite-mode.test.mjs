// MR-513: on Node before 24, --lite-mode turns WebAssembly off and Node's network client then throws after a command's work is done,
// so the command would exit 1 after committing. The cli refuses it at start, before the history is read or anything is written
// (NODE_LITE_MODE_UNSUPPORTED); on Node 24 the command runs as before. CI runs this file on both Nodes.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const BIN = resolve(fileURLToPath(new URL(".", import.meta.url)), "../bin/irontrellis.mjs");
const OLD_NODE = Number(process.versions.node.split(".")[0]) < 24;
const SENTENCE = "Node 22 with --lite-mode can't run IronTrellis safely: its network client needs WebAssembly, which that mode turns off. Remove --lite-mode or use Node 24.";
const run = (nodeArgs, args, env) => spawnSync(process.execPath, [...nodeArgs, BIN, ...args], { encoding: "utf8", timeout: 120_000, env: { ...process.env, NO_COLOR: "1", ...env } });

test("MR-513: --lite-mode (any spelling): refused at start on Node < 24 with nothing written; runs as before on Node 24", (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-mr513-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  const init = run([], ["init", "--no-next-key", "--reason", "test: MR-513"], env);
  assert.equal(init.status, 0, init.stdout + init.stderr);
  // (Node allows --lite-mode on the command line only, not in NODE_OPTIONS; V8 may print its own "Warning: disabling flag" line first.)
  for (const [label, nodeArgs, more] of [["--lite-mode", ["--lite-mode"], {}], ["-lite_mode", ["-lite_mode"], {}]]) {
    const before = readFileSync(history);
    const r = run(nodeArgs, ["agent", "create", "bea-" + label.replace(/\W/g, "")], { ...env, ...more });
    if (OLD_NODE) {
      assert.equal(r.status, 1, label + ": " + r.stdout + r.stderr);
      assert.equal(r.stderr.split("\n").filter((l) => l !== "" && !/^Warning: disabling flag /.test(l)).join("\n"), "error: NODE_LITE_MODE_UNSUPPORTED — " + SENTENCE, label);
      assert.equal(r.stdout, "", label);
      assert.deepEqual(readFileSync(history), before, label + ": nothing written");
      assert.equal(existsSync(history + ".lock"), false, label + ": no lock taken");
    } else {
      assert.equal(r.status, 0, label + ": " + r.stdout + r.stderr);
      assert.doesNotMatch(r.stderr, /NODE_LITE_MODE_UNSUPPORTED/, label);
      assert.notDeepEqual(readFileSync(history), before, label + ": the agent was created (Node " + process.versions.node + ")");
    }
  }
  // control: --lite-mode turned off again by its negation is not in effect, on every Node
  const off = run(["--lite-mode", "--no-lite-mode"], ["agent", "create", "cal"], env);
  assert.equal(off.status, 0, off.stdout + off.stderr);
});
