// Ordinary reader outputs only. Keep all data in memory and report hashes.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { plain as tool } from "./spawn-guard.mjs";
import { resolve } from "node:path";
import { Readable } from "node:stream";
import { GUARD_EVENTS, frontIsOn } from "../../bin/guard-events.mjs";
import { MAX_REQUEST_BYTES as cap } from "../../dist/guard-limits.js";
import { nodeClientEntry } from "../../dist/guard-clock.js";
import { collectGuardInput } from "../../dist/guard-input.js";
import { rowClock } from "./row-clock.mjs";

const program = resolve(process.argv[2]);
const sha = data => createHash("sha256").update(data).digest("hex");
const results = [];
const plain = Buffer.from('\uFEFF{"path":"café/🪴"}\r\n');
function body(n) {
  const b = Buffer.alloc(n, 120);
  const start = b.write('{"data":"');
  for (let at = start; at < n - 2; at += 4093) {
    b.write(at.toString(16).padStart(8, "0"), at, Math.min(8,n - 2 - at));
  }
  b.write('"}', n - 2);
  return b;
}
for (const [host,events] of Object.entries(GUARD_EVENTS)) {
  for (const event of events) {
    const args = [host,event];
    if (!frontIsOn(args)) continue;
    for (const n of [0,plain.length,cap - 1,cap,cap + 1,cap + 131073]) {
      const input = n === 0 ? Buffer.alloc(0) : n === plain.length ? plain : body(n);
      const expected = sha(input), prefix = Math.min(input.length,cap);
      const mode = input.length < cap ? "complete" : "local";
      const run = tool.spawnSync(program,args,{input,env:{},maxBuffer:cap*2,timeout:15000});
      assert.ifError(run.error);
      assert.deepEqual([run.status,run.signal],[0,null]);
      assert.equal(run.stderr.toString(),prefix + " " + mode + "\n");
      assert.equal(run.stdout.length,input.length);
      assert.equal(sha(run.stdout),expected);
      const budget = rowClock(nodeClientEntry(args).budget); // the time of this read, not of the whole script
      const source = Readable.from([input],{objectMode:false});
      const { input:saved } = await collectGuardInput(source,budget);
      assert.equal(saved.prefixBytes,prefix);
      assert.equal(saved.requestInput === undefined ? "local" : "complete",mode);
      const digest = createHash("sha256");
      let bytes = 0;
      for await (const chunk of saved.take()) { bytes += chunk.length; digest.update(chunk); }
      assert.equal(bytes,input.length);
      assert.equal(digest.digest("hex"),expected);
      results.push({host,event,bytes,prefix,mode,sha256:expected,matchedBoth:true});
    }
  }
}
assert.ok(results.length);
console.log(JSON.stringify({node:process.version,platform:process.platform,arch:process.arch,results},null,2));
