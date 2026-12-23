// MR-513: the hook refuses --lite-mode at start on Node < 24 (exit 2, so a host asking before a tool call blocks it), before
// reading its config or state; on Node 24 it runs as before. CI runs this file on both Nodes.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const BIN = resolve(fileURLToPath(new URL(".", import.meta.url)), "../bin/irontrellis-hook.mjs");
const OLD_NODE = Number(process.versions.node.split(".")[0]) < 24;

test("MR-513: irontrellis-hook with --lite-mode: refused at start on Node < 24 (exit 2), nothing written; on Node 24 not refused for it", (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-mr513-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const state = join(dir, "state");
  const r = spawnSync(process.execPath, ["--lite-mode", BIN, "--version"], { encoding: "utf8", timeout: 60_000, env: { ...process.env, IRONTRELLIS_HOME: state, NO_COLOR: "1" } });
  if (OLD_NODE) {
    assert.equal(r.status, 2, r.stdout + r.stderr);
    assert.match(r.stderr.replace(/^Warning: disabling flag [^\n]*\n/m, ""), /^IronTrellis: NODE_LITE_MODE_UNSUPPORTED — Node 22 with --lite-mode can't run IronTrellis safely: its network client needs WebAssembly, which that mode turns off\. Remove --lite-mode or use Node 24\.\n$/);
  } else {
    assert.doesNotMatch(r.stderr, /NODE_LITE_MODE_UNSUPPORTED/);
    assert.equal(r.status, 0, r.stdout + r.stderr);
  }
  assert.deepEqual(readdirSync(dir), [], "nothing written");
});
