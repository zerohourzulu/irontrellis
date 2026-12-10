// MR-513: the gateway server refuses --lite-mode at start on Node < 24 with its start-up refusal line (exit 2), before gateway.json,
// the history or a setup directory is touched; on Node 24 it runs as before. (The ops command: ops-gc-schedule-override.test.mjs.)
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const OLD_NODE = Number(process.versions.node.split(".")[0]) < 24;

test("MR-513: irontrellis-mcp-gateway setup with --lite-mode: refused at start on Node < 24 (exit 2), the directory not made; on Node 24 set up as without the flag", (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-gw-mr513-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const target = join(dir, "new");
  const r = spawnSync(process.execPath, ["--lite-mode", CLI, "setup", target], { encoding: "utf8", timeout: 120_000 });
  if (OLD_NODE) {
    assert.equal(r.status, 2, r.stdout + r.stderr);
    assert.deepEqual(JSON.parse(r.stderr.trim().split("\n").pop()), { status: "REFUSED", reason: "NODE_LITE_MODE_UNSUPPORTED", detail: "Node 22 with --lite-mode can't run IronTrellis safely: its network client needs WebAssembly, which that mode turns off. Nothing was started: the gateway is not running.", nextStep: "Remove --lite-mode or use Node 24." });
    assert.equal(existsSync(target), false, "nothing made");
    assert.deepEqual(readdirSync(dir), []);
  } else {
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.equal(existsSync(target), true, "set up as without the flag");
  }
});
