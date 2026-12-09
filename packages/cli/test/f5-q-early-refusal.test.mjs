// The early refusal (the Coordinator's ruling 20261122T235436Z; cli/src/history.ts refuseOwnerWriteHeap): an owner write whose
// history plainly cannot fit the JavaScript heap is refused before anything is opened, read or written, with the next step.
// The child runs with a small heap (--max-old-space-size=48 --max-semi-space-size=1: a 51 MiB limit) on a 12 MiB history,
// whose write needs about 99 MiB; with Node's default heap the same write runs.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { baseHistory, MiB } from "../../core/test/support/f5-fixture.mjs";

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const SMALL = ["--max-old-space-size=48", "--max-semi-space-size=1"];
const run = (node, args) => spawnSyncBounded(process.execPath, [...node, BIN, ...args], { encoding: "utf8", input: "", timeout: 120_000, env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" } });
const listing = (dir) => readdirSync(dir).sort().map((name) => { const s = statSync(join(dir, name)); return [name, s.size, s.mtimeMs, createHash("sha256").update(readFileSync(join(dir, name))).digest("hex")]; });

test("an owner write on a history the heap plainly cannot hold is refused before anything is opened; with room it runs", async () => {
  let clock = Date.now();
  const dir = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-q-heap-")));
  const { historyFile } = await baseHistory(join(dir, "h"), 12 * MiB, { now: () => (clock += 1) });
  const before = listing(join(dir, "h"));
  const commands = [["owner", "rotate-key"], ["owner", "rotate-key", "--reset-policy", "--reason", "early refusal control"],
    ["witness", "add", "http://127.0.0.1:9", "--verifier-key", "fake+00000000+AAAA", "--mode", "sync"]];
  for (const command of commands) {
    const r = run(SMALL, [...command, "--history", historyFile, "--json"]);
    assert.notEqual(r.status, 0, r.stdout + r.stderr);
    const error = JSON.parse(r.stdout).error;
    assert.equal(error.code, "OWNER_WRITE_HEAP_TOO_SMALL", r.stdout + r.stderr);
    // SPEC-HEAP-SELF-RAISE-05 4.7: the rule clause, then the reason the step kept the operator's own setting (R10).
    assert.match(error.message, /^This history is 12 MiB; an owner write needs about \d+ MiB of JavaScript heap \(measured for this command: \d+ MiB at 10 MiB of history and \d+ MiB at 100 MiB\) and this process allows 51 MiB\. IronTrellis did not raise the limit itself: the heap limit was set with --max-old-space-size \(in NODE_OPTIONS or on the node command line\), and your setting is kept\. Nothing was written\. Run again with NODE_OPTIONS=--max-old-space-size=\d+ \(MiB of heap\) on a machine with about \d+ MiB of memory free for it\.$/);
    assert.deepEqual(error.context?.selfRaise, { outcome: "not raised", reason: "operator setting" });
    assert.doesNotMatch(r.stderr, /heap out of memory/i);
    assert.deepEqual(listing(join(dir, "h")), before, command.join(" ") + ": the history and every side file are unchanged");
  }
  const roomy = run([], ["owner", "rotate-key", "--history", historyFile, "--json"]);
  assert.equal(roomy.status, 0, roomy.stdout + roomy.stderr);
  assert.equal(JSON.parse(roomy.stdout).rotated, true);
});
