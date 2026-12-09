// MR-308 (audit L4): the M3 preload's Windows trace mode records every write-class call after the lease unlink, synchronous
// and asynchronous, without re-entering its own wrappers; a run that writes nothing after the unlink leaves no trace. The
// Windows M3 test reads "no trace" as "no write followed the unlink", so a missed async write would pass it vacuously.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const PRELOAD = new URL("./support/eio-after-lease-unlink-preload.mjs", import.meta.url).href;
const PROBE = `import fs from 'node:fs'; import path from 'node:path';
const dir = process.argv[2], kind = process.argv[3];
fs.writeFileSync(path.join(dir, 'gateway-host.lock.json'), '{}');
fs.unlinkSync(path.join(dir, 'gateway-host.lock.json'));
if (kind === 'async') await fs.promises.writeFile(path.join(dir, 'after.txt'), 'x');
if (kind === 'mkdir') fs.mkdirSync(path.join(dir, 'newdir'));
console.log('done ' + kind);`;

for (const [kind, expected] of [["async", "promises.writeFile"], ["mkdir", "mkdirSync"], ["none", undefined]]) {
  test(`M3 preload trace: ${kind === "none" ? "no write after the unlink leaves no trace" : "a " + kind + " write after the unlink is traced"}`, (t) => {
    const dir = tracked(mkdtempSync(join(tmpdir(), "m3-trace-")));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const probe = join(dir, "probe.mjs"); writeFileSync(probe, PROBE);
    const trace = join(dir, "trace.txt");
    const r = spawnSync(process.execPath, ["--import", PRELOAD, probe, dir, kind], { encoding: "utf8", env: { ...process.env, M3_AFTER_UNLINK_TRACE: trace } });
    assert.equal(r.status, 0, r.stderr + r.stdout);
    assert.match(r.stdout, new RegExp("done " + kind));
    const lines = existsSync(trace) ? readFileSync(trace, "utf8").trim().split("\n").filter(Boolean) : [];
    if (expected === undefined) assert.deepEqual(lines, [], "nothing after the unlink, so no trace (console output is not a write)");
    else assert.deepEqual(lines, [expected]);
  });
}
