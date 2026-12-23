// One complete input at a time. Compare the native writer and production
// worker reader on an ordinary local stream, without starting any hook.
import assert from "node:assert/strict";
import { plain } from "./spawn-guard.mjs";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { resolve } from "node:path";
import { GUARD_EVENTS, frontIsOn } from "../../bin/guard-events.mjs";
import { MAX_REQUEST_BYTES as cap } from "../../dist/guard-limits.js";
import { receiveWorkerInput } from "../../dist/guard-input-frame.js";

const binary = resolve(process.argv[2]);
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const results = [];
function sample(n) {
  const data = Buffer.alloc(n, 32);
  for (let p = 0; p + 4 <= n; p += 4) data.writeUInt32BE(p, p);
  return data;
}
for (const [host, events] of Object.entries(GUARD_EVENTS)) {
  for (const event of events) {
    if (!frontIsOn([host, event])) continue;
    for (const data of [Buffer.alloc(0), Buffer.from('{"text":"café/🪴"}\r\n'),
      ...[65535, 65536, 65537, cap - 1, cap, cap + 1, cap + 131073].map(sample)]) {
      const child = plain.spawn(binary, [host, event], { env: {}, stdio: ["pipe", "pipe", "inherit"] });
      const closing = once(child, "close");
      const reading = receiveWorkerInput(child.stdout);
      child.stdin.end(data);
      const [[code, signal], read] = await Promise.all([closing, reading]);
      assert.deepEqual([code, signal], [0, null]);
      assert.equal(read.length, data.length);
      assert.equal(sha(read), sha(data));
      assert.deepEqual(read, data);
      results.push({ host, event, length: data.length, sha256: sha(read), equal: true, code });
    }
  }
}
assert.ok(results.length);
console.log(JSON.stringify({ node: process.version, platform: process.platform, arch: process.arch, results }, null, 2));
