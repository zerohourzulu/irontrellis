// Ordinary streams only. The child becomes Node in place. Compare the
// final worker-reader bytes to the source with a length and SHA-256.
import assert from "node:assert/strict";
import { spawnSync, withTestCondition } from "./spawn-guard.mjs";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { GUARD_EVENTS, frontIsOn } from "../../bin/guard-events.mjs";
import { MAX_REQUEST_BYTES as cap } from "../../dist/guard-limits.js";
const binary = resolve(process.argv[2]);
const reader = fileURLToPath(new URL("./step1b-feeder-reader.mjs", import.meta.url));
const results = [];
function sample(n) {
  const bytes = Buffer.alloc(n, 10);
  for (let i = 0; i + 4 <= n; i += 4) bytes.writeUInt32BE(i, i);
  return bytes;
}
for (const [host, events] of Object.entries(GUARD_EVENTS)) {
  for (const event of events) {
    if (!frontIsOn([host, event])) continue;
    for (const input of [Buffer.alloc(0), Buffer.from('{"name":"café/🪴"}\r\n'),
      ...[65535, 65536, 65537, cap - 1, cap, cap + 1, cap + 131073].map(sample)]) {
      // MR-586 addendum 18 (S1): the child becomes Node on a script that imports dist/: a checked start (the test condition, a scratch HOME).
      const p = spawnSync(binary, [process.execPath, reader, host, event], {
        env: withTestCondition({ HOME: process.env.HOME }), input, timeout: 30000, maxBuffer: 4096,
      });
      assert.ifError(p.error);
      assert.deepEqual([p.status, p.signal, p.stderr.length], [0, null, 0]);
      const read = JSON.parse(p.stdout.toString());
      const sha256 = createHash("sha256").update(input).digest("hex");
      assert.deepEqual(read, { pid: p.pid, bytes: input.length, sha256 });
      results.push({ host, event, bytes: input.length, sha256, samePid: true, equal: true });
    }
  }
}
{
  const expectedFront = [
    "claude-code/linux/entry",
    "claude-code/darwin/entry",
    "codex/linux/entry",
    "codex/darwin/entry",
  ];
  const resultsPerRoute = 9;
  const direct = ["claude-code", "codex", "cursor"];
  const expectedRoutes = direct.reduce((total, host) => {
    const listed = expectedFront.includes([host, process.platform, "entry"].join("/"));
    return total + (listed ? (host === "cursor" ? 3 : 1) : 0);
  }, 0);
  assert.equal(results.length, expectedRoutes * resultsPerRoute);
}
console.log(JSON.stringify({ node: process.version, platform: process.platform, arch: process.arch, results }, null, 2));
